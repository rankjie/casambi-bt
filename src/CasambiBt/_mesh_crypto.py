"""Firmware-verified Casambi Evolution RF Mesh cryptography and packet codecs.

Ground truth: Casambi Evolution firmware v46.1 (0x396c, 0x159c8, 0x15b38, 0x17090,
0x17190, 0x172fc, 0x17466, 0x174b0, 0x175b8, 0x17690, 0x177e2, 0x183dc, 0x18414)
and v50.0 (0x1e6ec).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from hashlib import sha256
from typing import Any, Final

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.cmac import CMAC

# Firmware v46.1 0x17964 lookup table (0x00650231): network.mode -> NRF_RADIO->MODE.
NETWORK_MODE_TO_RADIO_MODE: Final[dict[int, int]] = {
    0: 1,  # NetworkMode2M    -> RADIO_MODE_MODE_Nrf_2Mbit
    1: 3,  # NetworkMode1M    -> RADIO_MODE_MODE_Ble_1Mbit
    2: 2,  # NetworkMode250K  -> RADIO_MODE_MODE_Nrf_250Kbit
    4: 5,  # NetworkModeLR125K -> RADIO_MODE_MODE_Ble_LR125Kbit
    5: 6,  # NetworkModeLR500K -> RADIO_MODE_MODE_Ble_LR500Kbit
}

MESH_PKT_UNIT_STATE: Final[int] = 1
MESH_PKT_HEARTBEAT: Final[int] = 2
MESH_PKT_INVOCATIONS: Final[int] = 3
MESH_PKT_SLEEP_STATE: Final[int] = 4
MESH_PKT_MESHFU_CTRL1: Final[int] = 5
MESH_PKT_MESHFU_CTRL2: Final[int] = 6
MESH_PKT_CLOCK: Final[int] = 7
MESH_PKT_NET_CONFIG: Final[int] = 8
MESH_PKT_STATE_AND_INVOCATIONS: Final[int] = 9
MESH_PKT_MESHFU_DATA1: Final[int] = 10
MESH_PKT_MESHFU_DATA2: Final[int] = 11

# Epoch for monotonic 40-bit 10ms sequence numbers (2020-01-01T00:00:00Z).
MESH_SEQ_EPOCH_S: Final[float] = 1577836800.0
MESH_SEQ_MASK: Final[int] = (1 << 40) - 1


def fold_sha256(data: bytes) -> bytes:
    """Fold SHA-256 into 16 bytes: digest[:16] XOR digest[16:] (v46.1 0x1e674)."""
    digest = sha256(data).digest()
    return bytes(digest[i] ^ digest[i + 16] for i in range(16))


def derive_mesh_key(uuid_6b: bytes, manager_key_16b: bytes) -> bytes:
    """Derive 16-byte RF mesh key from network UUID and managerKey (v46.1 0x177e2)."""
    if len(uuid_6b) != 6:
        raise ValueError(f"Expected 6-byte network UUID, got {len(uuid_6b)}")
    if len(manager_key_16b) != 16:
        raise ValueError(f"Expected 16-byte managerKey, got {len(manager_key_16b)}")
    return fold_sha256(uuid_6b + manager_key_16b)


def mesh_channel_to_freq_offset(channel: int) -> int:
    """Convert Casambi channel index to nRF52 RADIO->FREQUENCY offset (2400 + offset MHz)."""
    return (channel % 40) * 2 + 1


def unpack_mesh_channels(channels_word: int) -> tuple[int, int]:
    """Extract (ch0, ch1) channel indices from network['channels'] (e.g. 5641 -> (9, 22))."""
    ch0 = channels_word & 0xFF
    ch1 = (channels_word >> 8) & 0xFF
    if ch1 == 0:
        ch1 = ch0
    return ch0, ch1


def network_mode_to_radio_mode(network_mode: int) -> int:
    """Map Casambi network['mode'] to nRF52 RADIO->MODE register value."""
    if network_mode not in NETWORK_MODE_TO_RADIO_MODE:
        raise ValueError(f"Unsupported Casambi network RF mode {network_mode}")
    return NETWORK_MODE_TO_RADIO_MODE[network_mode]


@dataclass(frozen=True, slots=True)
class NetworkRadioParams:
    """RF PHY and cryptographic parameters extracted from cached/cloud network JSON."""

    uuid_6b: bytes
    manager_key_16b: bytes
    mesh_key: bytes
    ch0: int
    ch1: int
    ch0_freq: int
    ch1_freq: int
    network_mode: int
    radio_mode: int

    @property
    def base0(self) -> int:
        u0 = int.from_bytes(self.uuid_6b[:4], "little")
        return (u0 << 8) & 0xFFFFFFFF

    @property
    def prefix0(self) -> int:
        return self.uuid_6b[0]


def extract_radio_params(raw_network_data: dict[str, Any] | None) -> NetworkRadioParams:
    """Extract RF mesh radio configuration and keys from Casambi network JSON."""
    if not isinstance(raw_network_data, dict):
        raise ValueError("Network configuration JSON is missing.")
    net = raw_network_data.get("network")
    if not isinstance(net, dict):
        raise ValueError("Invalid Casambi network JSON structure.")

    uuid_hex = net.get("uuid")
    manager_hex = net.get("managerKey")
    if not isinstance(uuid_hex, str) or len(uuid_hex.strip()) != 12:
        raise ValueError("Evolution RF mesh requires 6-byte network 'uuid'.")
    if not isinstance(manager_hex, str) or len(manager_hex.strip()) != 32:
        raise ValueError(
            "Evolution RF mesh requires 16-byte 'managerKey' (network manager/admin key)."
        )

    uuid_6b = bytes.fromhex(uuid_hex.strip())
    manager_key_16b = bytes.fromhex(manager_hex.strip())
    channels_word = int(net.get("channels", 0))
    ch0, ch1 = unpack_mesh_channels(channels_word)
    network_mode = int(net.get("mode", 0))
    radio_mode = network_mode_to_radio_mode(network_mode)

    return NetworkRadioParams(
        uuid_6b=uuid_6b,
        manager_key_16b=manager_key_16b,
        mesh_key=derive_mesh_key(uuid_6b, manager_key_16b),
        ch0=ch0,
        ch1=ch1,
        ch0_freq=mesh_channel_to_freq_offset(ch0),
        ch1_freq=mesh_channel_to_freq_offset(ch1),
        network_mode=network_mode,
        radio_mode=radio_mode,
    )


def _aes128_ctr_le(key: bytes, nonce_prefix_12b: bytes, data: bytes) -> bytes:
    """AES-128-CTR with 32-bit LITTLE-ENDIAN block counter at bytes[12..15].

    Verified in firmware v46.1 0x396c..0x39cc: `str r4, [r6, #0x1c]` writes block
    index 0, 1, 2, ... as little-endian uint32 into the last 4 bytes of the ECB block.
    """
    if len(nonce_prefix_12b) != 12:
        raise ValueError("AES-CTR nonce prefix must be 12 bytes")
    if not data:
        return b""

    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    out = bytearray(len(data))
    block_idx = 0
    for offset in range(0, len(data), 16):
        ctr_block = nonce_prefix_12b + struct.pack("<I", block_idx)
        keystream = enc.update(ctr_block)
        chunk = data[offset : offset + 16]
        for i, b in enumerate(chunk):
            out[offset + i] = b ^ keystream[i]
        block_idx += 1
    enc.finalize()
    return bytes(out)


def _mesh_nonce_prefix(uuid_6b: bytes, src_unit: int, seq_5b: bytes) -> bytes:
    """Build 12-byte mesh CTR nonce prefix: uuid[0..5] || src_unit || seq[4] || seq[0..3]."""
    return uuid_6b + bytes([src_unit & 0xFF, seq_5b[4]]) + seq_5b[:4]


def _aes128_cmac_8(key: bytes, data: bytes) -> bytes:
    """Compute truncated 8-byte RFC 4493 AES-128-CMAC (v46.1 0x159c8 / 0x15ba2)."""
    mac = CMAC(algorithms.AES(key))
    mac.update(data)
    return mac.finalize()[:8]


@dataclass(frozen=True, slots=True)
class MeshPacket:
    """Decrypted and CMAC-verified Casambi Evolution RF Mesh packet."""

    hdr_byte: int
    pkt_type: int
    src_unit: int
    seq: int
    seq_5b: bytes
    plaintext: bytes
    extra_byte: int | None = None
    trailing_ext: bytes = b""


def encrypt_mesh_packet(
    pkt_type: int,
    src_unit: int,
    seq: int,
    plaintext: bytes,
    *,
    uuid_6b: bytes,
    mesh_key: bytes,
    hdr_flags: int = 0,
) -> bytes:
    """Build an on-air Casambi Evolution RF Mesh PDU (v46.1 0x15b38)."""
    if not (1 <= pkt_type <= 11):
        raise ValueError(f"Invalid mesh pkt_type {pkt_type}")
    if not (1 <= src_unit <= 250):
        raise ValueError(f"Invalid mesh src_unit {src_unit} (expected 1..250)")
    if seq < 0 or seq > MESH_SEQ_MASK:
        raise ValueError(f"seq out of 40-bit range: {seq}")

    payload_len = 1 + 5 + len(plaintext) + 8
    if payload_len > 222:
        raise ValueError(f"Mesh PDU too long ({payload_len} > 222)")

    hdr_byte = (hdr_flags & 0xF0) | (pkt_type & 0x0F)
    seq_5b = seq.to_bytes(5, "little")
    nonce_prefix = _mesh_nonce_prefix(uuid_6b, src_unit, seq_5b)
    ciphertext = _aes128_ctr_le(mesh_key, nonce_prefix, plaintext)
    body = bytes([hdr_byte, payload_len, src_unit]) + seq_5b + ciphertext
    cmac_8 = _aes128_cmac_8(mesh_key, body)
    return body + cmac_8


def decrypt_mesh_packet(
    raw_pdu: bytes,
    *,
    uuid_6b: bytes,
    mesh_key: bytes,
) -> MeshPacket:
    """Verify CMAC and decrypt one on-air Casambi Evolution RF Mesh PDU (v46.1 0x17190)."""
    if len(raw_pdu) < 16:
        raise ValueError(f"Mesh PDU too short ({len(raw_pdu)} bytes)")

    hdr_byte = raw_pdu[0]
    declared_len = raw_pdu[1]
    if declared_len < 14 or declared_len > 222:
        raise ValueError(f"Invalid mesh length {declared_len}")
    total_len = declared_len + 2
    if len(raw_pdu) < total_len:
        raise ValueError(f"Truncated mesh PDU ({len(raw_pdu)} < {total_len})")

    pkt_type = hdr_byte & 0x0F
    if pkt_type > 11:
        raise ValueError(f"Invalid mesh pkt_type {pkt_type}")

    frame = raw_pdu[:total_len]
    trailing_len = 7 if (hdr_byte & 0x20) else 0
    if len(frame) < 16 + trailing_len:
        raise ValueError("Mesh PDU too short for extension + CMAC")

    trailing_ext = frame[len(frame) - trailing_len :] if trailing_len else b""
    signed_end = len(frame) - trailing_len
    signed_body = frame[: signed_end - 8]
    got_cmac = frame[signed_end - 8 : signed_end]

    expected_cmac = _aes128_cmac_8(mesh_key, signed_body)
    if got_cmac != expected_cmac:
        raise InvalidSignature("Mesh packet CMAC verification failed")

    src_unit = signed_body[2]
    seq_5b = signed_body[3:8]
    seq = int.from_bytes(seq_5b, "little")
    ciphertext = signed_body[8:]
    nonce_prefix = _mesh_nonce_prefix(uuid_6b, src_unit, seq_5b)
    plaintext = _aes128_ctr_le(mesh_key, nonce_prefix, ciphertext)

    extra_byte: int | None = None
    if hdr_byte & 0x10 and plaintext:
        extra_byte = plaintext[0]
        plaintext = plaintext[1:]

    return MeshPacket(
        hdr_byte=hdr_byte,
        pkt_type=pkt_type,
        src_unit=src_unit,
        seq=seq,
        seq_5b=seq_5b,
        plaintext=plaintext,
        extra_byte=extra_byte,
        trailing_ext=trailing_ext,
    )


@dataclass(frozen=True, slots=True)
class MeshUnitStateRecord:
    """One UnitState record decoded from pkt_type 1 or pkt_type 9 (v46.1 0x17690)."""

    unit_id: int
    online: bool
    on: bool
    state: bytes
    prio: int
    con: int
    sid: int
    state_seq: int
    ttl: int
    flags_word: int

    def to_callback_dict(self) -> dict[str, Any]:
        """Convert into the exact dict format emitted by CasambiClient._parseUnitStates()."""
        flags = (0x02 if self.online else 0x00) | (0x01 if self.on else 0x00)
        if self.con:
            flags |= 0x04
        if self.sid:
            flags |= 0x08
        return {
            "id": self.unit_id,
            "online": self.online,
            "on": self.on,
            "state": self.state,
            "flags": flags,
            "prio": self.prio,
            "state_len": len(self.state),
            "padding_len": 0,
            "con": self.con,
            "sid": self.sid,
            "extra_byte": 0xFF,
            "extra_float": 1.0,
        }


def parse_mesh_unit_state_record(
    buf: bytes, offset: int = 0
) -> tuple[MeshUnitStateRecord | None, int]:
    """Parse one UnitState record starting at offset (v46.1 0x17690)."""
    if len(buf) - offset < 8:
        return None, offset

    pos = offset
    unit_id = buf[pos]
    pos += 1
    word = int.from_bytes(buf[pos : pos + 4], "big")
    pos += 4
    state_seq = int.from_bytes(buf[pos : pos + 2], "big")
    pos += 2
    ttl = buf[pos]
    pos += 1

    has_sid = bool((word >> 28) & 1)
    sid = 0
    if has_sid:
        if pos >= len(buf):
            return None, offset
        sid = buf[pos]
        pos += 1

    state_len = (word >> 16) & 0x1F
    if state_len > 16 or len(buf) - pos < state_len:
        return None, offset

    state = buf[pos : pos + state_len]
    pos += state_len

    con = word & 0xFF
    prio = (word >> 24) & 0x0F
    online_bit = bool((word >> 23) & 1)
    online = online_bit and ttl != 0xFF
    on = online

    return (
        MeshUnitStateRecord(
            unit_id=unit_id,
            online=online,
            on=on,
            state=state,
            prio=prio,
            con=con,
            sid=sid,
            state_seq=state_seq,
            ttl=ttl,
            flags_word=word,
        ),
        pos,
    )


def parse_mesh_pkt_type1(plaintext: bytes) -> tuple[int, list[MeshUnitStateRecord]]:
    """Parse pkt_type 1 (UnitState flood, v46.1 0x1728e)."""
    if len(plaintext) < 4:
        return 0, []
    state_hash = int.from_bytes(plaintext[:4], "big")
    records: list[MeshUnitStateRecord] = []
    pos = 4
    while pos < len(plaintext):
        rec, new_pos = parse_mesh_unit_state_record(plaintext, pos)
        if rec is None or new_pos <= pos:
            break
        records.append(rec)
        pos = new_pos
    return state_hash, records


@dataclass(frozen=True, slots=True)
class MeshHeartbeat:
    """Decoded pkt_type 2 heartbeat + neighbor auth challenges (v46.1 0x172fc)."""

    state_hash: int
    challenge: int
    uptime_flags: int
    neighbor_tags: tuple[tuple[int, int, int], ...]  # (peer_id, link_quality, tag_u32)


def parse_mesh_pkt_type2(plaintext: bytes) -> MeshHeartbeat | None:
    """Parse pkt_type 2 (Node heartbeat + neighbor auth, v46.1 0x172fc)."""
    if len(plaintext) < 10:
        return None
    state_hash = int.from_bytes(plaintext[0:4], "big")
    challenge = int.from_bytes(plaintext[4:8], "big")
    uptime_flags = int.from_bytes(plaintext[8:10], "big")
    entries: list[tuple[int, int, int]] = []
    pos = 10
    while pos + 6 <= len(plaintext):
        peer_id = plaintext[pos]
        link_q = plaintext[pos + 1]
        tag = int.from_bytes(plaintext[pos + 2 : pos + 6], "big")
        entries.append((peer_id, link_q, tag))
        pos += 6
    return MeshHeartbeat(
        state_hash=state_hash,
        challenge=challenge,
        uptime_flags=uptime_flags,
        neighbor_tags=tuple(entries),
    )


def parse_mesh_pkt_type3(plaintext: bytes) -> tuple[int, bytes] | None:
    """Parse pkt_type 3 (Mesh invocations, v46.1 0x183dc).

    Returns (battery_or_state_byte, raw_invocation_stream) when sub_type == 0.
    """
    if len(plaintext) < 2 or plaintext[0] != 0x00:
        return None
    return plaintext[1], plaintext[2:]


def parse_mesh_pkt_type4(plaintext: bytes) -> bytes | None:
    """Parse pkt_type 4 (Sleeping/battery switch & sensor state, v46.1 0x18414)."""
    if len(plaintext) < 2 or plaintext[0] != 0x01:
        return None
    state_len = min(plaintext[1], 16)
    if len(plaintext) < 2 + state_len:
        return None
    return plaintext[2 : 2 + state_len]


def parse_mesh_pkt_type9(
    plaintext: bytes,
) -> tuple[int, MeshUnitStateRecord | None, bytes]:
    """Parse pkt_type 9 (Combined UnitState + Invocations, v46.1 0x17466)."""
    if len(plaintext) < 4:
        return 0, None, b""
    inv_hash = int.from_bytes(plaintext[:4], "big")
    rec, pos = parse_mesh_unit_state_record(plaintext, 4)
    if rec is None:
        return inv_hash, None, b""
    return inv_hash, rec, plaintext[pos:]


def compute_neighbor_auth_tag(
    *,
    mesh_key: bytes,
    uuid_6b: bytes,
    src_unit: int,
    seq_5b: bytes,
    peer_challenge: int,
) -> int:
    """Compute 32-bit neighbor auth CMAC tag for pkt_type 2 (v46.1 0x174b0..0x17508)."""
    block = (
        uuid_6b
        + bytes([src_unit & 0xFF, seq_5b[4]])
        + seq_5b[:4]
        + (peer_challenge & 0xFFFFFFFF).to_bytes(4, "little")
    )
    mac = CMAC(algorithms.AES(mesh_key))
    mac.update(block)
    digest = mac.finalize()
    return int.from_bytes(digest[:4], "little")


def build_mesh_invocation_packet(
    *,
    src_unit: int,
    seq: int,
    invocation_bytes: bytes,
    uuid_6b: bytes,
    mesh_key: bytes,
    battery_byte: int = 0x00,
) -> bytes:
    """Build an encrypted, CMAC-signed pkt_type 3 RF Mesh invocation PDU (v46.1 0x183dc).

    Verified in v46.1 0x183dc: pkt_type 3 accepts invocations directly without a prior
    pkt_type 2 neighbor handshake, requiring only valid mesh_key CMAC, src_unit in 1..250,
    strictly increasing 40-bit seq, and sub_type == 0x00.
    """
    plaintext = bytes([0x00, battery_byte & 0xFF]) + invocation_bytes
    return encrypt_mesh_packet(
        MESH_PKT_INVOCATIONS,
        src_unit,
        seq,
        plaintext,
        uuid_6b=uuid_6b,
        mesh_key=mesh_key,
    )


def build_mesh_heartbeat_packet(
    *,
    src_unit: int,
    seq: int,
    state_hash: int,
    challenge: int,
    uptime_flags: int,
    peer_challenges: dict[int, int],
    uuid_6b: bytes,
    mesh_key: bytes,
    link_quality: int = 0x33,
) -> bytes:
    """Build an encrypted pkt_type 2 heartbeat + neighbor auth response PDU (v46.1 0x172fc)."""
    seq_5b = seq.to_bytes(5, "little")
    parts = [
        state_hash.to_bytes(4, "big"),
        challenge.to_bytes(4, "big"),
        uptime_flags.to_bytes(2, "big"),
    ]
    for peer_id, peer_ch in list(peer_challenges.items())[:20]:
        tag = compute_neighbor_auth_tag(
            mesh_key=mesh_key,
            uuid_6b=uuid_6b,
            src_unit=src_unit,
            seq_5b=seq_5b,
            peer_challenge=peer_ch,
        )
        parts.append(bytes([peer_id & 0xFF, link_quality & 0xFF]) + tag.to_bytes(4, "big"))
    return encrypt_mesh_packet(
        MESH_PKT_HEARTBEAT,
        src_unit,
        seq,
        b"".join(parts),
        uuid_6b=uuid_6b,
        mesh_key=mesh_key,
    )
