"""Tests for Casambi Evolution RF Mesh crypto, dongle wire protocol, and CasambiDongleClient."""

from __future__ import annotations

import asyncio
import queue
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from CasambiBt import Casambi, CasambiDongleClient, ProtocolMode
from CasambiBt._dongle_protocol import (
    CFG_FLAG_BLE_ADV_RX,
    CFG_FLAG_ENABLE_TX,
    CFG_FLAG_LED_ENABLE,
    CMD_GET_STATS,
    CMD_PING,
    CMD_SET_CONFIG,
    CMD_STOP,
    CMD_TX_FRAME,
    EVT_ACK,
    EVT_PONG,
    EVT_RX_FRAME,
    EVT_STATS,
    EVT_TX_DONE,
    PROTO_VERSION,
    STATUS_OK,
    FrameDecoder,
    cobs_decode,
    cobs_encode,
    crc16_ccitt,
    decode_pong,
    decode_rx_frame,
    decode_stats,
    encode_set_config,
    encode_tx_frame,
    pack_frame,
)
from CasambiBt._mesh_crypto import (
    MESH_PKT_INVOCATIONS,
    MESH_PKT_STATE_AND_INVOCATIONS,
    MESH_PKT_UNIT_STATE,
    _aes128_ctr_le,
    build_mesh_heartbeat_packet,
    build_mesh_invocation_packet,
    compute_neighbor_auth_tag,
    decrypt_mesh_packet,
    derive_mesh_key,
    encrypt_mesh_packet,
    extract_radio_params,
    mesh_channel_to_freq_offset,
    network_mode_to_radio_mode,
    parse_mesh_pkt_type1,
    parse_mesh_pkt_type2,
    parse_mesh_pkt_type3,
    parse_mesh_pkt_type4,
    parse_mesh_pkt_type9,
    unpack_mesh_channels,
)
from CasambiBt._operation import OpCode
from CasambiBt._unit import Group, Scene, Unit, UnitControl, UnitControlType, UnitType
from CasambiBt.errors import ProtocolError


SAMPLE_UUID_HEX = "112233445566"
SAMPLE_MANAGER_KEY_HEX = "00112233445566778899aabbccddeeff"


def _make_sample_network_json() -> dict:
    return {
        "network": {
            "id": "net-1",
            "name": "Test Evo Mesh",
            "revision": 7,
            "grade": 2,
            "protocolVersion": 11,
            "uuid": SAMPLE_UUID_HEX,
            "managerKey": SAMPLE_MANAGER_KEY_HEX,
            "channels": 5641,  # ch0=9 (2419 MHz), ch1=22 (2445 MHz)
            "mode": 0,  # NetworkMode2M -> RADIO_MODE_Nrf_2Mbit (1)
            "units": [
                {
                    "deviceID": 1,
                    "uuid": "001122334401",
                    "address": "00:11:22:33:44:01",
                    "name": "Ceiling Light",
                    "firmware": "46.1",
                    "type": 100,
                },
                {
                    "deviceID": 10,
                    "uuid": "00112233440a",
                    "address": "00:11:22:33:44:0a",
                    "name": "Wall Switch",
                    "firmware": "46.1",
                    "type": 100,
                },
            ],
            "groups": [{"groupID": 2, "name": "Living Room", "units": [1]}],
            "scenes": [{"sceneID": 3, "name": "Evening"}],
            "keyStore": {"keys": []},
        }
    }


def _build_unit_state_record(
    *,
    unit_id: int,
    state: bytes,
    state_seq: int = 42,
    ttl: int = 1,
    online: bool = True,
    prio: int = 2,
    con: int = 0,
    sid: int | None = None,
) -> bytes:
    word = (
        ((1 if sid is not None else 0) << 28)
        | ((prio & 0x0F) << 24)
        | ((1 if online else 0) << 23)
        | ((len(state) & 0x1F) << 16)
        | (con & 0xFF)
    )
    out = bytearray()
    out.append(unit_id & 0xFF)
    out.extend(word.to_bytes(4, "big"))
    out.extend(state_seq.to_bytes(2, "big"))
    out.append(ttl & 0xFF)
    if sid is not None:
        out.append(sid & 0xFF)
    out.extend(state)
    return bytes(out)


def _build_button_invocation(
    *,
    origin_unit: int,
    handle: int,
    target_unit: int,
    button_index: int = 0,
    opcode: int = 29,
    payload: bytes = b"\x80\x00\x00",
) -> bytes:
    """Build an EVO Type 7 / pkt_type 3 button invocation frame (9-byte hdr + payload)."""
    flags = (2 << 11) | (len(payload) & 0x3F)
    origin = ((origin_unit & 0xFF) << 8) | (handle & 0xFF)
    target = ((target_unit & 0xFF) << 8) | 0x06  # target_type 0x06 = switch button
    age = 0
    return struct.pack(">HBHHH", flags, opcode + button_index, origin, target, age) + payload


class FakeDongleSerial:
    """In-memory serial transport emulating the nRF52840 MDK USB Dongle firmware."""

    def __init__(self) -> None:
        self.is_open = True
        self._rx_queue: queue.Queue[bytes] = queue.Queue()
        self._host_decoder = FrameDecoder()
        self.received_commands: list[tuple[int, int, bytes]] = []
        self.tx_frames: list[tuple[int, int, int, bytes]] = []
        self.last_config: bytes | None = None
        self.stopped = False

    def inject_rx_mesh_pdu(
        self,
        pdu: bytes,
        *,
        channel: int = 19,
        rssi_dbm: int = -58,
        rxmatch: int = 0,
        crc_ok: bool = True,
        ts_us: int = 123456,
    ) -> None:
        flags = 0x01 if crc_ok else 0x00
        payload = struct.pack("<IBbBB", ts_us, channel, rssi_dbm, rxmatch, flags) + pdu
        self._rx_queue.put(pack_frame(EVT_RX_FRAME, 0, payload))

    def read(self, size: int = 256) -> bytes:
        if not self.is_open:
            raise OSError("Port closed")
        try:
            data = self._rx_queue.get(timeout=0.02)
            return data[:size]
        except queue.Empty:
            return b""

    def write(self, data: bytes) -> int:
        if not self.is_open:
            raise OSError("Port closed")
        for msg_type, seq, payload in self._host_decoder.feed(data):
            self.received_commands.append((msg_type, seq, payload))
            if msg_type == CMD_PING:
                pong = struct.pack("<BBBBB", PROTO_VERSION, 1, 0, 1, 0x07)
                self._rx_queue.put(pack_frame(EVT_PONG, seq, pong))
            elif msg_type == CMD_SET_CONFIG:
                self.last_config = payload
                self._rx_queue.put(pack_frame(EVT_ACK, seq, bytes([CMD_SET_CONFIG, STATUS_OK])))
            elif msg_type == CMD_TX_FRAME:
                ch_mask, repeats, interval_ms = struct.unpack_from("<BBH", payload, 0)
                pdu = payload[4:]
                self.tx_frames.append((ch_mask, repeats, interval_ms, pdu))
                self._rx_queue.put(pack_frame(EVT_TX_DONE, seq, bytes([STATUS_OK, repeats * 2])))
            elif msg_type == CMD_GET_STATS:
                stats = struct.pack("<IIIIII", 12, 1, 2, len(self.tx_frames), 0, 987654)
                self._rx_queue.put(pack_frame(EVT_STATS, seq, stats))
            elif msg_type == CMD_STOP:
                self.stopped = True
                self._rx_queue.put(pack_frame(EVT_ACK, seq, bytes([CMD_STOP, STATUS_OK])))
        return len(data)

    def flush(self) -> None:
        pass

    def close(self) -> None:
        self.is_open = False


class TestMeshCrypto(unittest.TestCase):
    def test_radio_param_extraction_and_channels(self) -> None:
        self.assertEqual(unpack_mesh_channels(5641), (9, 22))
        self.assertEqual(mesh_channel_to_freq_offset(9), 19)
        self.assertEqual(mesh_channel_to_freq_offset(22), 45)
        self.assertEqual(network_mode_to_radio_mode(0), 1)
        self.assertEqual(network_mode_to_radio_mode(1), 3)
        self.assertEqual(network_mode_to_radio_mode(4), 5)

        params = extract_radio_params(_make_sample_network_json())
        self.assertEqual(params.uuid_6b, bytes.fromhex(SAMPLE_UUID_HEX))
        self.assertEqual(params.ch0_freq, 19)
        self.assertEqual(params.ch1_freq, 45)
        self.assertEqual(params.radio_mode, 1)
        self.assertEqual(params.prefix0, 0x11)
        self.assertEqual(params.base0, 0x33221100)
        self.assertEqual(
            params.mesh_key,
            derive_mesh_key(
                bytes.fromhex(SAMPLE_UUID_HEX), bytes.fromhex(SAMPLE_MANAGER_KEY_HEX)
            ),
        )

        # Missing managerKey must fail loudly
        bad = _make_sample_network_json()
        del bad["network"]["managerKey"]
        with self.assertRaises(ValueError):
            extract_radio_params(bad)

    def test_aes128_ctr_little_endian_counter_multi_block(self) -> None:
        """Verify multi-block AES-CTR increments nonce[12..15] as LITTLE-ENDIAN uint32 (v46.1 0x396c)."""
        key = bytes.fromhex("0123456789abcdef0123456789abcdef")
        nonce_prefix = bytes.fromhex("1122334455660a0011223344")
        plaintext = bytes(range(40))  # 3 AES blocks (0, 1, 2)

        ct = _aes128_ctr_le(key, nonce_prefix, plaintext)
        self.assertEqual(_aes128_ctr_le(key, nonce_prefix, ct), plaintext)

        # Explicitly verify block 1 uses <I (01 00 00 00) and NOT >I (00 00 00 01)
        ecb = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
        ks_block1_le = ecb.update(nonce_prefix + b"\x01\x00\x00\x00")
        ks_block1_be = ecb.update(nonce_prefix + b"\x00\x00\x00\x01")
        ecb.finalize()

        expected_ct_block1 = bytes(plaintext[16 + i] ^ ks_block1_le[i] for i in range(16))
        wrong_ct_block1 = bytes(plaintext[16 + i] ^ ks_block1_be[i] for i in range(16))
        self.assertEqual(ct[16:32], expected_ct_block1)
        self.assertNotEqual(ct[16:32], wrong_ct_block1)

    def test_encrypt_decrypt_roundtrip_and_cmac_tamper(self) -> None:
        params = extract_radio_params(_make_sample_network_json())
        plaintext = b"Casambi Evolution multi-block mesh payload check 1234567890"
        pdu = encrypt_mesh_packet(
            MESH_PKT_INVOCATIONS,
            src_unit=250,
            seq=0x0102030405,
            plaintext=plaintext,
            uuid_6b=params.uuid_6b,
            mesh_key=params.mesh_key,
        )
        pkt = decrypt_mesh_packet(pdu, uuid_6b=params.uuid_6b, mesh_key=params.mesh_key)
        self.assertEqual(pkt.pkt_type, MESH_PKT_INVOCATIONS)
        self.assertEqual(pkt.src_unit, 250)
        self.assertEqual(pkt.seq, 0x0102030405)
        self.assertEqual(pkt.plaintext, plaintext)

        # Bit flip must trigger InvalidSignature
        tampered = bytearray(pdu)
        tampered[10] ^= 0x01
        with self.assertRaises(InvalidSignature):
            decrypt_mesh_packet(bytes(tampered), uuid_6b=params.uuid_6b, mesh_key=params.mesh_key)

    def test_hdr_flags_extra_byte_and_trailing_ext(self) -> None:
        params = extract_radio_params(_make_sample_network_json())
        inner = b"\xAA" + b"\x00\x00hello"
        base_pdu = encrypt_mesh_packet(
            MESH_PKT_INVOCATIONS,
            src_unit=12,
            seq=99,
            plaintext=inner,
            uuid_6b=params.uuid_6b,
            mesh_key=params.mesh_key,
            hdr_flags=0x10,
        )
        pkt = decrypt_mesh_packet(base_pdu, uuid_6b=params.uuid_6b, mesh_key=params.mesh_key)
        self.assertEqual(pkt.extra_byte, 0xAA)
        self.assertEqual(pkt.plaintext, b"\x00\x00hello")

        # Now add trailing 7-byte extension (hdr_byte & 0x20)
        # Re-sign body with hdr_flags=0x20 and adjusted length (+7)
        body = bytearray(
            encrypt_mesh_packet(
                MESH_PKT_INVOCATIONS,
                src_unit=12,
                seq=100,
                plaintext=b"\x00\x00world",
                uuid_6b=params.uuid_6b,
                mesh_key=params.mesh_key,
                hdr_flags=0x20,
            )
        )
        body[1] += 7
        # Recompute CMAC over signed_body (bytes[0:-8]) then append 7-byte ext
        from CasambiBt._mesh_crypto import _aes128_cmac_8

        signed = bytes(body[:-8])
        full_with_ext = signed + _aes128_cmac_8(params.mesh_key, signed) + b"\x01\x02\x03\x04\x05\x06\x07"
        pkt_ext = decrypt_mesh_packet(
            full_with_ext, uuid_6b=params.uuid_6b, mesh_key=params.mesh_key
        )
        self.assertEqual(pkt_ext.plaintext, b"\x00\x00world")
        self.assertEqual(pkt_ext.trailing_ext, b"\x01\x02\x03\x04\x05\x06\x07")

    def test_packet_type_parsers_and_builders(self) -> None:
        params = extract_radio_params(_make_sample_network_json())

        # pkt_type 1
        rec1 = _build_unit_state_record(unit_id=1, state=b"\x80", state_seq=10, ttl=1, online=True)
        rec2 = _build_unit_state_record(
            unit_id=2, state=b"\x00", state_seq=11, ttl=0xFF, online=True, sid=5
        )
        state_hash, records = parse_mesh_pkt_type1(b"\xde\xad\xbe\xef" + rec1 + rec2)
        self.assertEqual(state_hash, 0xDEADBEEF)
        self.assertEqual(len(records), 2)
        self.assertTrue(records[0].online)
        self.assertEqual(records[0].state, b"\x80")
        self.assertFalse(records[1].online)  # ttl == 0xFF -> offline
        self.assertEqual(records[1].sid, 5)

        # pkt_type 2 heartbeat + neighbor auth tag
        hb_pdu = build_mesh_heartbeat_packet(
            src_unit=250,
            seq=1234,
            state_hash=0x11223344,
            challenge=0xAABBCCDD,
            uptime_flags=0x0042,
            peer_challenges={1: 0x55667788},
            uuid_6b=params.uuid_6b,
            mesh_key=params.mesh_key,
        )
        hb_pkt = decrypt_mesh_packet(hb_pdu, uuid_6b=params.uuid_6b, mesh_key=params.mesh_key)
        hb = parse_mesh_pkt_type2(hb_pkt.plaintext)
        self.assertIsNotNone(hb)
        assert hb is not None
        self.assertEqual(hb.state_hash, 0x11223344)
        self.assertEqual(hb.challenge, 0xAABBCCDD)
        self.assertEqual(hb.uptime_flags, 0x0042)
        self.assertEqual(len(hb.neighbor_tags), 1)
        expected_tag = compute_neighbor_auth_tag(
            mesh_key=params.mesh_key,
            uuid_6b=params.uuid_6b,
            src_unit=250,
            seq_5b=(1234).to_bytes(5, "little"),
            peer_challenge=0x55667788,
        )
        self.assertEqual(hb.neighbor_tags[0], (1, 0x33, expected_tag))

        # pkt_type 3
        inv = _build_button_invocation(origin_unit=10, handle=1, target_unit=10)
        p3_pdu = build_mesh_invocation_packet(
            src_unit=250,
            seq=55,
            invocation_bytes=inv,
            uuid_6b=params.uuid_6b,
            mesh_key=params.mesh_key,
        )
        p3_pkt = decrypt_mesh_packet(p3_pdu, uuid_6b=params.uuid_6b, mesh_key=params.mesh_key)
        parsed3 = parse_mesh_pkt_type3(p3_pkt.plaintext)
        self.assertEqual(parsed3, (0x00, inv))
        self.assertIsNone(parse_mesh_pkt_type3(b"\x01\x00" + inv))

        # pkt_type 4
        self.assertEqual(parse_mesh_pkt_type4(b"\x01\x03\xaa\xbb\xcc"), b"\xaa\xbb\xcc")
        self.assertIsNone(parse_mesh_pkt_type4(b"\x02\x01\xff"))

        # pkt_type 9
        inv_hash, p9_rec, p9_inv = parse_mesh_pkt_type9(b"\x12\x34\x56\x78" + rec1 + inv)
        self.assertEqual(inv_hash, 0x12345678)
        self.assertIsNotNone(p9_rec)
        assert p9_rec is not None
        self.assertEqual(p9_rec.unit_id, 1)
        self.assertEqual(p9_inv, inv)


class TestDongleProtocol(unittest.TestCase):
    def test_crc16_and_cobs_roundtrips(self) -> None:
        self.assertEqual(crc16_ccitt(b"123456789"), 0x29B1)
        for sample in [b"", b"\x00", b"\x00\x00\x00", b"\x01\x02\x00\x03\x00", bytes(range(1, 255)) * 2]:
            enc = cobs_encode(sample)
            self.assertNotIn(0, enc)
            self.assertEqual(cobs_decode(enc), sample)

    def test_frame_decoder_fragmentation_and_resync(self) -> None:
        f1 = pack_frame(CMD_PING, 1, b"")
        f2 = pack_frame(CMD_SET_CONFIG, 2, encode_set_config(
            uuid_6b=bytes.fromhex(SAMPLE_UUID_HEX),
            ch0_freq=19,
            ch1_freq=45,
            radio_mode=1,
            flags=CFG_FLAG_ENABLE_TX | CFG_FLAG_LED_ENABLE,
        ))
        corrupt = bytearray(f1)
        corrupt[2] ^= 0xFF
        stream = b"\x00\x00" + bytes(corrupt) + f1 + f2

        dec = FrameDecoder()
        got: list[tuple[int, int, bytes]] = []
        for b in stream:
            got.extend(dec.feed(bytes([b])))

        self.assertEqual(len(got), 2)
        self.assertEqual(got[0], (CMD_PING, 1, b""))
        self.assertEqual(got[1][0], CMD_SET_CONFIG)
        self.assertEqual(got[1][1], 2)
        self.assertEqual(len(got[1][2]), 13)
        self.assertGreaterEqual(dec.dropped_frames, 1)

    def test_payload_codecs(self) -> None:
        pong = decode_pong(struct.pack("<BBBBB", 1, 1, 0, 1, 0x07))
        self.assertEqual(pong.proto_version, 1)
        self.assertEqual(pong.board_name, "nrf52840_mdk_usb_dongle")
        self.assertEqual(pong.firmware_version, "1.0")

        rx_raw = struct.pack("<IBbBB", 5000, 45, -62, 0, 1) + b"\x01\x02\x03"
        rx = decode_rx_frame(rx_raw)
        self.assertEqual(rx.timestamp_us, 5000)
        self.assertEqual(rx.freq_offset, 45)
        self.assertEqual(rx.freq_mhz, 2445)
        self.assertEqual(rx.rssi_dbm, -62)
        self.assertTrue(rx.crc_ok)
        self.assertEqual(rx.pdu, b"\x01\x02\x03")

        tx_raw = encode_tx_frame(b"\xaa\xbb", channel_mask=0x03, repeat_count=3, repeat_interval_ms=12)
        self.assertEqual(tx_raw, b"\x03\x03\x0c\x00\xaa\xbb")

        stats = decode_stats(struct.pack("<IIIIII", 10, 2, 3, 5, 1, 999))
        self.assertEqual(
            (stats.rx_ok, stats.rx_crc_err, stats.rx_dropped, stats.tx_ok, stats.tx_err),
            (10, 2, 3, 5, 1),
        )


class TestDongleClientAndCasambiEndToEnd(unittest.IsolatedAsyncioTestCase):
    def _make_mock_network(self):
        raw = _make_sample_network_json()
        utype = UnitType(
            id=100,
            model="Dimmer",
            manufacturer="Casambi",
            mode="Default",
            stateLength=1,
            controls=[
                UnitControl(
                    type=UnitControlType.DIMMER, offset=0, length=8, default=0, readonly=False
                )
            ],
            eventProfile={
                "controls": [
                    {
                        "type": "dimmer",
                        "offset": 0,
                        "length": 8,
                        "default": 0,
                        "readonly": False,
                    }
                ]
            },
        )
        u1 = Unit(
            _typeId=100,
            deviceId=1,
            uuid="001122334401",
            address="00:11:22:33:44:01",
            name="Ceiling Light",
            firmwareVersion="46.1",
            unitType=utype,
        )
        u10 = Unit(
            _typeId=100,
            deviceId=10,
            uuid="00112233440a",
            address="00:11:22:33:44:0a",
            name="Wall Switch",
            firmwareVersion="46.1",
            unitType=utype,
        )
        g2 = Group(groudId=2, name="Living Room", units=[u1])
        s3 = Scene(sceneId=3, name="Evening")

        class _MockNet:
            _networkRevision = 7
            _networkName = "Test Evo Mesh"
            _id = "net-1"
            rawNetworkData = raw
            units = [u1, u10]
            groups = [g2]
            scenes = [s3]

            async def disconnect(self) -> None:
                pass

        return _MockNet(), u1, u10, g2, s3

    async def test_rx_and_phase2_tx_end_to_end(self) -> None:
        fake = FakeDongleSerial()
        net, u1, u10, _g2, s3 = self._make_mock_network()
        params = extract_radio_params(net.rawNetworkData)

        with tempfile.TemporaryDirectory() as tmp:
            casa = Casambi(cachePath=Path(tmp))
            casa._casaNetwork = net  # type: ignore[assignment]

            unit_changes: list[Unit] = []
            switch_events: list[dict] = []
            net_events: list[dict] = []
            diags: list[dict] = []
            disconnected: list[bool] = []

            casa.registerUnitChangedHandler(unit_changes.append)
            casa.registerSwitchEventHandler(switch_events.append)
            casa.registerNetworkEventHandler(net_events.append)
            casa.registerReceiveDiagnosticHandler(diags.append)
            casa.registerDisconnectCallback(lambda: disconnected.append(True))

            client = CasambiDongleClient(
                "/dev/fake-mdk",
                casa._dataCallback,
                casa._disconnectCallback,
                net,  # type: ignore[arg-type]
                invocationCallback=casa._invocationCallback,
                receiveDiagnosticCallback=casa._receiveDiagnosticCallback,
                txEnabled=True,
                listenBleAdv=True,
                transportFactory=lambda _p: fake,
            )
            casa._casaClient = client
            await casa._connectClient()

            self.assertTrue(casa.connected)
            self.assertEqual(client.protocolMode, ProtocolMode.MESH_DONGLE)
            self.assertEqual(
                casa.connectionInfo,
                {
                    "address": "/dev/fake-mdk",
                    "gateway_unit": 250,
                    "device_protocol": PROTO_VERSION,
                    "protocol_mode": "mesh_dongle",
                },
            )
            self.assertIsNotNone(fake.last_config)
            assert fake.last_config is not None
            self.assertEqual(fake.last_config[:6], params.uuid_6b)
            self.assertEqual(fake.last_config[6], 19)
            self.assertEqual(fake.last_config[7], 45)
            self.assertEqual(fake.last_config[8], 1)
            self.assertEqual(
                fake.last_config[9],
                CFG_FLAG_LED_ENABLE | CFG_FLAG_ENABLE_TX | CFG_FLAG_BLE_ADV_RX,
            )

            # 1) Inject pkt_type 1 UnitState for unit 1 (dimmer = 200)
            rec = _build_unit_state_record(unit_id=1, state=b"\xc8", state_seq=77, ttl=1)
            pdu1 = encrypt_mesh_packet(
                MESH_PKT_UNIT_STATE,
                src_unit=1,
                seq=1001,
                plaintext=b"\x01\x02\x03\x04" + rec,
                uuid_6b=params.uuid_6b,
                mesh_key=params.mesh_key,
            )
            fake.inject_rx_mesh_pdu(pdu1, channel=19, rssi_dbm=-55)
            # Duplicate same state_seq must be deduplicated
            fake.inject_rx_mesh_pdu(pdu1, channel=45, rssi_dbm=-56)

            # 2) Inject pkt_type 3 button press from wireless switch unit 10
            btn_inv = _build_button_invocation(
                origin_unit=10, handle=1, target_unit=10, button_index=0, payload=b"\x80\x00\x00"
            )
            pdu3 = build_mesh_invocation_packet(
                src_unit=10,
                seq=2001,
                invocation_bytes=btn_inv,
                uuid_6b=params.uuid_6b,
                mesh_key=params.mesh_key,
            )
            fake.inject_rx_mesh_pdu(pdu3, channel=19, rssi_dbm=-61)

            # 3) Inject pkt_type 9 combined state + button invocation
            rec_b = _build_unit_state_record(unit_id=1, state=b"\x40", state_seq=78, ttl=1)
            btn_inv2 = _build_button_invocation(
                origin_unit=10, handle=2, target_unit=10, button_index=1, payload=b"\x80\x00\x00"
            )
            pdu9 = encrypt_mesh_packet(
                MESH_PKT_STATE_AND_INVOCATIONS,
                src_unit=1,
                seq=1002,
                plaintext=b"\xaa\xbb\xcc\xdd" + rec_b + btn_inv2,
                uuid_6b=params.uuid_6b,
                mesh_key=params.mesh_key,
            )
            fake.inject_rx_mesh_pdu(pdu9, channel=45, rssi_dbm=-54)

            # 4) Inject tampered frame + BLE adv frame (should not crash or pollute events)
            tampered = bytearray(pdu3)
            tampered[-1] ^= 0x55
            fake.inject_rx_mesh_pdu(bytes(tampered), channel=19)
            fake.inject_rx_mesh_pdu(b"\x00\x11\x22\x33", channel=2, rxmatch=4)

            # Wait briefly for reader loop to drain queue
            for _ in range(40):
                if len(unit_changes) >= 2 and len(switch_events) >= 2:
                    break
                await asyncio.sleep(0.01)

            self.assertEqual(len(unit_changes), 2)  # duplicate seq 77 was suppressed
            self.assertIsNotNone(u1.state)
            assert u1.state is not None
            self.assertEqual(u1.state.dimmer, 0x40)
            self.assertEqual(client.peerRssi[1], -54)
            self.assertEqual(client.peerRssi[10], -61)
            self.assertEqual(len(switch_events), 2)
            self.assertEqual(switch_events[0]["unit_id"], 10)
            self.assertEqual(switch_events[0]["button_event_index"], 0)
            self.assertEqual(switch_events[0]["event"], "button_press")
            self.assertEqual(switch_events[1]["button_event_index"], 1)
            self.assertEqual(switch_events[1]["event"], "button_press")
            self.assertTrue(any(d.get("stage") == "connection" for d in diags))
            self.assertTrue(any(d.get("verified") is False for d in diags))
            self.assertTrue(
                any(
                    d.get("stage") == "evo_receive"
                    and d.get("rf_rssi_dbm") == -55
                    and d.get("rf_channel_mhz") == 2419
                    for d in diags
                )
            )
            self.assertGreaterEqual(len(net_events), 3)
            self.assertTrue(all("rf_rssi_dbm" in ev and "rf_channel_mhz" in ev for ev in net_events))
            self.assertTrue(
                any(
                    ev.get("rf_rssi_dbm") == -61 and ev.get("rf_channel_mhz") == 2419 and ev.get("rf_src_unit") == 10
                    for ev in net_events
                )
            )

            # 5) Phase-2 Active TX: setLevel + switchToScene
            await casa.setLevel(u1, 180)
            await casa.switchToScene(s3, 255)
            # Also verify origin_unit stays 250 even if OperationsContext.origin > 255
            casa._opContext.origin = 0x0100
            await casa.setLevel(u1, 100)

            self.assertEqual(len(fake.tx_frames), 3)
            prev_seq = 0
            decoded_ops = []
            for ch_mask, repeats, interval_ms, pdu in fake.tx_frames:
                self.assertEqual(ch_mask, 0x03)
                self.assertEqual(repeats, 3)
                self.assertEqual(interval_ms, 12)
                dec_pkt = decrypt_mesh_packet(pdu, uuid_6b=params.uuid_6b, mesh_key=params.mesh_key)
                self.assertEqual(dec_pkt.pkt_type, MESH_PKT_INVOCATIONS)
                self.assertEqual(dec_pkt.src_unit, 250)
                self.assertGreater(dec_pkt.seq, prev_seq)
                prev_seq = dec_pkt.seq

                parsed = parse_mesh_pkt_type3(dec_pkt.plaintext)
                self.assertIsNotNone(parsed)
                assert parsed is not None
                _, inv_bytes = parsed
                flags, opcode, origin, target, _age = struct.unpack(">HBHHH", inv_bytes[:9])
                payload = inv_bytes[9:]
                self.assertEqual(origin >> 8, 250)
                self.assertGreaterEqual(origin & 0xFF, 1)
                decoded_ops.append((opcode, target, payload, flags & 0x3F))

            self.assertEqual(decoded_ops[0], (OpCode.SetLevel, (1 << 8) | 0x01, b"\xb4", 1))
            self.assertEqual(decoded_ops[1], (OpCode.SetLevel, (3 << 8) | 0x04, b"\xff", 1))
            self.assertEqual(decoded_ops[2], (OpCode.SetLevel, (1 << 8) | 0x01, b"\x64", 1))

            # 6) Stats query & clean disconnect
            stats = await client.getStats()
            self.assertEqual(stats.tx_ok, 3)

            await casa.disconnect()
            self.assertTrue(fake.stopped)
            self.assertFalse(casa.connected)

    async def test_passive_mode_blocks_tx(self) -> None:
        fake = FakeDongleSerial()
        net, u1, _u10, _g2, _s3 = self._make_mock_network()

        with tempfile.TemporaryDirectory() as tmp:
            casa = Casambi(cachePath=Path(tmp))
            casa._casaNetwork = net  # type: ignore[assignment]
            client = CasambiDongleClient(
                "/dev/fake-passive",
                casa._dataCallback,
                casa._disconnectCallback,
                net,  # type: ignore[arg-type]
                txEnabled=False,
                transportFactory=lambda _p: fake,
            )
            casa._casaClient = client
            await casa._connectClient()

            with self.assertRaises(ProtocolError):
                await casa.setLevel(u1, 128)

            await casa.disconnect()

    async def test_casambi_connect_with_dongle_port_uses_dongle_client(self) -> None:
        fake = FakeDongleSerial()
        raw = _make_sample_network_json()

        with tempfile.TemporaryDirectory() as tmp:
            casa = Casambi(cachePath=Path(tmp))

            async def _fake_load(self_net) -> None:
                pass

            async def _fake_has_cache(self_net) -> bool:
                return True

            async def _fake_login(self_net, _pwd: str, _offline: bool = False) -> None:
                pass

            async def _fake_update(self_net, _offline: bool = False) -> None:
                self_net._networkRevision = 7
                self_net._networkName = "Test Evo Mesh"
                self_net._id = "net-1"
                self_net._rawNetworkData = raw
                self_net.units = []
                self_net.groups = []
                self_net.scenes = []

            with (
                patch("CasambiBt._network.Network.load", _fake_load),
                patch("CasambiBt._network.Network.hasCache", _fake_has_cache),
                patch("CasambiBt._network.Network.logIn", _fake_login),
                patch("CasambiBt._network.Network.update", _fake_update),
                patch("CasambiBt._dongle_client._open_serial_port", lambda _p: fake),
            ):
                await casa.connect(
                    "11:22:33:44:55:66",
                    "",
                    forceOffline=True,
                    donglePort="/dev/serial/by-id/usb-Casambi",
                    dongleUnitId=245,
                )

            self.assertTrue(casa.connected)
            self.assertIsInstance(casa._casaClient, CasambiDongleClient)
            self.assertEqual(casa.connectionInfo["gateway_unit"], 245)  # type: ignore[index]
            self.assertEqual(casa.connectionInfo["protocol_mode"], "mesh_dongle")  # type: ignore[index]
            await casa.disconnect()

    async def test_fetch_network_loads_metadata_without_opening_radio(self) -> None:
        raw = _make_sample_network_json()

        with tempfile.TemporaryDirectory() as tmp:
            casa = Casambi(cachePath=Path(tmp))

            async def _fake_load(self_net) -> None:
                pass

            async def _fake_login(self_net, _pwd: str, _offline: bool = False) -> None:
                pass

            async def _fake_update(self_net, _offline: bool = False) -> None:
                self_net._networkRevision = 7
                self_net._networkName = "Cloud Only Net"
                self_net._id = "net-cloud"
                self_net._rawNetworkData = raw
                self_net.units = []
                self_net.groups = []
                self_net.scenes = []

            with (
                patch("CasambiBt._network.Network.load", _fake_load),
                patch("CasambiBt._network.Network.logIn", _fake_login),
                patch("CasambiBt._network.Network.update", _fake_update),
            ):
                await casa.fetchNetwork("11:22:33:44:55:66", "secret")

            self.assertFalse(casa.connected)
            self.assertIsNone(casa._casaClient)
            self.assertEqual(casa.networkName, "Cloud Only Net")
            await casa.disconnect()


if __name__ == "__main__":
    unittest.main()
