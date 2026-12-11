"""USB Serial transport client for direct Casambi Evolution RF Mesh access via nRF52840 Dongle."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Final, Protocol

from cryptography.exceptions import InvalidSignature

from ._client import ConnectionState, IncommingPacketType, ProtocolMode
from ._dongle_protocol import (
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
    DonglePong,
    DongleRxFrame,
    DongleStats,
    FrameDecoder,
    decode_pong,
    decode_rx_frame,
    decode_stats,
    encode_set_config,
    encode_tx_frame,
    pack_frame,
)
from ._mesh_crypto import (
    MESH_PKT_HEARTBEAT,
    MESH_PKT_INVOCATIONS,
    MESH_PKT_SLEEP_STATE,
    MESH_PKT_STATE_AND_INVOCATIONS,
    MESH_PKT_UNIT_STATE,
    MESH_SEQ_EPOCH_S,
    MESH_SEQ_MASK,
    NetworkRadioParams,
    build_mesh_invocation_packet,
    decrypt_mesh_packet,
    extract_radio_params,
    parse_mesh_pkt_type1,
    parse_mesh_pkt_type2,
    parse_mesh_pkt_type3,
    parse_mesh_pkt_type4,
    parse_mesh_pkt_type9,
)
from ._network import Network
from ._switch_events import SwitchEventStreamDecoder
from .errors import BluetoothError, ConnectionStateError, ProtocolError

CASAMBI_DONGLE_VID: Final[int] = 0x1209
CASAMBI_DONGLE_PID: Final[int] = 0xCA5A
DEFAULT_BAUDRATE: Final[int] = 115200
COMMAND_TIMEOUT_S: Final[float] = 5.0
DEFAULT_TX_REPEATS: Final[int] = 3
DEFAULT_TX_INTERVAL_MS: Final[int] = 12


@dataclass(frozen=True, slots=True)
class DongleInfo:
    """Discovered USB serial port candidate for the Casambi RF Mesh Dongle."""

    device: str
    description: str
    vid: int | None
    pid: int | None
    serial_number: str | None
    manufacturer: str | None
    is_casambi_dongle: bool


def discover_dongles() -> list[DongleInfo]:
    """List USB serial devices, ordering flashed Casambi RF Mesh Dongles first."""
    try:
        from serial.tools import list_ports  # type: ignore[import-untyped]
    except ImportError:
        return []

    found: list[DongleInfo] = []
    for port in list_ports.comports():
        vid = getattr(port, "vid", None)
        pid = getattr(port, "pid", None)
        desc = str(getattr(port, "description", "") or port.device)
        mfg = getattr(port, "manufacturer", None)
        prod = str(getattr(port, "product", "") or "")
        is_casambi = (vid == CASAMBI_DONGLE_VID and pid == CASAMBI_DONGLE_PID) or (
            "casambi" in desc.lower() or "casambi" in prod.lower()
        )
        found.append(
            DongleInfo(
                device=port.device,
                description=prod or desc,
                vid=vid,
                pid=pid,
                serial_number=getattr(port, "serial_number", None),
                manufacturer=mfg,
                is_casambi_dongle=is_casambi,
            )
        )

    found.sort(key=lambda d: (not d.is_casambi_dongle, d.device))
    return found


class SerialTransport(Protocol):
    """Minimal synchronous byte-stream contract (satisfied by pyserial.Serial and test fakes)."""

    @property
    def is_open(self) -> bool: ...
    def read(self, size: int = 1) -> bytes: ...
    def write(self, data: bytes) -> int: ...
    def flush(self) -> None: ...
    def close(self) -> None: ...


def _open_serial_port(port: str, baudrate: int = DEFAULT_BAUDRATE) -> SerialTransport:
    try:
        import serial  # type: ignore[import-untyped]
    except ImportError as err:
        raise BluetoothError(
            "pyserial is required for USB Mesh Dongle mode (pip install pyserial)."
        ) from err

    try:
        return serial.Serial(
            port=port,
            baudrate=baudrate,
            timeout=0.1,
            write_timeout=2.0,
        )
    except Exception as err:
        raise BluetoothError(f"Failed to open Casambi RF Mesh Dongle at {port}: {err}") from err


def _pick_unused_unit_id(network: Network, requested: int | None) -> int:
    """Choose a mesh source unit ID in 1..250 that does not collide with real units."""
    if requested is not None:
        if not (1 <= requested <= 250):
            raise ValueError(f"dongleUnitId must be between 1 and 250, got {requested}")
        return requested
    used = {u.deviceId for u in getattr(network, "units", ())}
    for candidate in range(250, 0, -1):
        if candidate not in used:
            return candidate
    return 250


def _initial_mesh_seq() -> int:
    """Return a strictly increasing 40-bit sequence base (10 ms ticks since 2020-01-01)."""
    ticks = int(max(1.0, (time.time() - MESH_SEQ_EPOCH_S) * 100.0))
    return ticks & MESH_SEQ_MASK


class CasambiDongleClient:
    """Direct RF Mesh client talking to the nRF52840 MDK USB Dongle over USB CDC ACM."""

    def __init__(
        self,
        port: str,
        dataCallback: Callable[[IncommingPacketType, dict[str, Any]], None],
        disonnectedCallback: Callable[[], None],
        network: Network,
        *,
        invocationCallback: Callable[[bytes, int | None, int], None] | None = None,
        receiveDiagnosticCallback: Callable[[dict[str, Any]], None] | None = None,
        unitId: int | None = None,
        txEnabled: bool = True,
        listenBleAdv: bool = False,
        dwellMs: int = 15,
        txPowerDbm: int = 4,
        txRepeats: int = DEFAULT_TX_REPEATS,
        txIntervalMs: int = DEFAULT_TX_INTERVAL_MS,
        transportFactory: Callable[[str], SerialTransport] | None = None,
    ) -> None:
        self.address = port
        self._port = port
        self._network = network
        self._dataCallback = dataCallback
        self._disconnectedCallback = disonnectedCallback
        self._invocationCallback = invocationCallback
        self._receiveDiagnosticCallback = receiveDiagnosticCallback
        self._requestedUnitId = unitId
        self._txEnabled = txEnabled
        self._listenBleAdv = listenBleAdv
        self._dwellMs = dwellMs
        self._txPowerDbm = txPowerDbm
        self._txRepeats = txRepeats
        self._txIntervalMs = txIntervalMs
        self._transportFactory = transportFactory or _open_serial_port

        self._logger = logging.getLogger(__name__)
        self._switchDecoder = SwitchEventStreamDecoder(self._logger)

        self._protocolMode: ProtocolMode = ProtocolMode.MESH_DONGLE
        self._connectionState: ConnectionState = ConnectionState.NONE
        self._unit: int | None = None
        self._deviceProtocolVersion: int | None = PROTO_VERSION
        self._radioParams: NetworkRadioParams | None = None
        self._pong: DonglePong | None = None

        self._serial: SerialTransport | None = None
        self._readerTask: asyncio.Task[None] | None = None
        self._writeLock = asyncio.Lock()
        self._cmdSeq = 0
        self._pending: dict[int, asyncio.Future[tuple[int, bytes]]] = {}
        self._closing = False

        self._inPacketCount = 0
        self._meshSeq = _initial_mesh_seq()
        self._originHandle = 0
        self._peerRssi: dict[int, int] = {}
        self._peerChallenges: dict[int, int] = {}
        self._lastPeerStateSeq: dict[int, int] = {}
        self._currentRxMetadata: dict[str, Any] | None = None

    @property
    def protocolMode(self) -> ProtocolMode:
        return self._protocolMode

    @property
    def is_link_alive(self) -> bool:
        if self._connectionState != ConnectionState.AUTHENTICATED:
            return False
        if self._serial is None or not self._serial.is_open:
            return False
        if self._readerTask is not None and self._readerTask.done():
            return False
        return True

    @property
    def dongleInfo(self) -> DonglePong | None:
        return self._pong

    @property
    def radioParams(self) -> NetworkRadioParams | None:
        return self._radioParams

    @property
    def peerRssi(self) -> dict[int, int]:
        """Latest observed RF RSSI (dBm) per Casambi unit ID."""
        return dict(self._peerRssi)

    @property
    def currentRxMetadata(self) -> dict[str, Any] | None:
        """RF metadata for the mesh packet currently being dispatched, if any."""
        return self._currentRxMetadata

    async def connect(self) -> None:
        """Open the USB Dongle, verify firmware, and start RF Mesh RX (+ active TX)."""
        if self._connectionState != ConnectionState.NONE:
            await self.disconnect()

        try:
            params = extract_radio_params(self._network.rawNetworkData)
        except ValueError as err:
            raise ProtocolError(str(err)) from err

        self._radioParams = params
        self._unit = _pick_unused_unit_id(self._network, self._requestedUnitId)
        self._closing = False
        self._switchDecoder.reset()
        self._peerRssi.clear()
        self._peerChallenges.clear()
        self._lastPeerStateSeq.clear()
        self._inPacketCount = 0

        loop = asyncio.get_running_loop()
        self._serial = await loop.run_in_executor(None, self._transportFactory, self._port)
        self._connectionState = ConnectionState.CONNECTED
        self._readerTask = asyncio.create_task(
            self._reader_loop(), name=f"casambi-dongle-rx-{self._port}"
        )

        try:
            evt_type, pong_payload = await self._send_command(CMD_PING, b"")
            if evt_type != EVT_PONG:
                raise ProtocolError(f"Unexpected PING response type 0x{evt_type:02x}")
            self._pong = decode_pong(pong_payload)
            if self._pong.proto_version != PROTO_VERSION:
                raise ProtocolError(
                    f"Unsupported dongle protocol version {self._pong.proto_version}"
                )

            cfg_flags = CFG_FLAG_LED_ENABLE
            if self._txEnabled:
                cfg_flags |= CFG_FLAG_ENABLE_TX
            if self._listenBleAdv:
                cfg_flags |= CFG_FLAG_BLE_ADV_RX

            cfg_payload = encode_set_config(
                uuid_6b=params.uuid_6b,
                ch0_freq=params.ch0_freq,
                ch1_freq=params.ch1_freq,
                radio_mode=params.radio_mode,
                flags=cfg_flags,
                dwell_ms=self._dwellMs,
                tx_power=self._txPowerDbm,
            )
            ack_type, ack_payload = await self._send_command(CMD_SET_CONFIG, cfg_payload)
            if ack_type != EVT_ACK or len(ack_payload) < 2 or ack_payload[1] != STATUS_OK:
                status = ack_payload[1] if len(ack_payload) >= 2 else -1
                raise ProtocolError(f"Dongle rejected RF config (status={status})")

            self._connectionState = ConnectionState.AUTHENTICATED
            self._logger.info(
                "Connected Casambi RF Mesh Dongle (%s fw=%s) on %s "
                "(unit=%d, ch=%d/%d MHz, mode=%d, tx=%s)",
                self._pong.board_name,
                self._pong.firmware_version,
                self._port,
                self._unit,
                2400 + params.ch0_freq,
                2400 + params.ch1_freq,
                params.radio_mode,
                self._txEnabled,
            )
        except BaseException:
            await self.disconnect()
            raise

    async def disconnect(self) -> None:
        """Stop radio and close the USB serial connection cleanly."""
        self._closing = True
        was_connected = self._connectionState != ConnectionState.NONE
        self._connectionState = ConnectionState.NONE

        if was_connected and self._serial is not None and self._serial.is_open:
            try:
                await asyncio.wait_for(self._send_command(CMD_STOP, b""), timeout=1.0)
            except Exception:
                self._logger.debug("Ignoring CMD_STOP error during dongle disconnect.")

        task = self._readerTask
        self._readerTask = None
        if task is not None and not task.done():
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task

        for fut in list(self._pending.values()):
            if not fut.done():
                fut.cancel()
        self._pending.clear()

        ser = self._serial
        self._serial = None
        if ser is not None:
            try:
                ser.close()
            except Exception:
                self._logger.debug("Error closing dongle serial port.", exc_info=True)

    async def getStats(self) -> DongleStats:
        """Query live radio RX/TX counters from the dongle."""
        evt_type, payload = await self._send_command(CMD_GET_STATS, b"")
        if evt_type != EVT_STATS:
            raise ProtocolError(f"Unexpected STATS response 0x{evt_type:02x}")
        return decode_stats(payload)

    async def send(self, packet: bytes) -> None:
        """Encrypt and transmit an EVO INVOCATION packet directly on the Casambi RF Mesh."""
        if not self.is_link_alive or self._radioParams is None or self._unit is None:
            raise ConnectionStateError(
                ConnectionState.AUTHENTICATED, self._connectionState
            )
        if not self._txEnabled:
            raise ProtocolError("Dongle active TX is disabled (passive sniffer mode).")

        # Stamp our virtual mesh unit ID + rolling 1..255 handle into origin
        # so relays and receivers always attribute invocations to this dongle node
        # (even after 255 commands when OperationsContext.origin wraps past 0x00FF).
        patched = bytearray(packet)
        if len(patched) >= 5:
            self._originHandle = (self._originHandle % 255) + 1
            patched[3] = self._unit & 0xFF
            patched[4] = self._originHandle

        self._meshSeq = (self._meshSeq + 1) & MESH_SEQ_MASK
        if self._meshSeq == 0:
            self._meshSeq = 1

        mesh_pdu = build_mesh_invocation_packet(
            src_unit=self._unit,
            seq=self._meshSeq,
            invocation_bytes=bytes(patched),
            uuid_6b=self._radioParams.uuid_6b,
            mesh_key=self._radioParams.mesh_key,
        )
        tx_payload = encode_tx_frame(
            mesh_pdu,
            channel_mask=0x03,
            repeat_count=self._txRepeats,
            repeat_interval_ms=self._txIntervalMs,
        )
        try:
            evt_type, resp = await self._send_command(CMD_TX_FRAME, tx_payload)
        except Exception as err:
            if not self.is_link_alive:
                raise ConnectionStateError(
                    ConnectionState.AUTHENTICATED, ConnectionState.NONE
                ) from err
            raise

        if evt_type != EVT_TX_DONE or len(resp) < 2 or resp[0] != STATUS_OK:
            status = resp[0] if resp else -1
            raise ProtocolError(f"Dongle RF TX failed (status={status})")

    async def _send_command(
        self, cmd_type: int, payload: bytes, *, timeout: float = COMMAND_TIMEOUT_S
    ) -> tuple[int, bytes]:
        if self._serial is None or not self._serial.is_open:
            raise ConnectionStateError(ConnectionState.CONNECTED, ConnectionState.NONE)

        async with self._writeLock:
            self._cmdSeq = (self._cmdSeq + 1) & 0xFF
            seq = self._cmdSeq
            loop = asyncio.get_running_loop()
            fut: asyncio.Future[tuple[int, bytes]] = loop.create_future()
            self._pending[seq] = fut
            wire = pack_frame(cmd_type, seq, payload)
            try:
                await loop.run_in_executor(None, self._write_sync, wire)
                return await asyncio.wait_for(fut, timeout=timeout)
            except TimeoutError as err:
                raise ProtocolError(
                    f"Timed out waiting for dongle response to cmd 0x{cmd_type:02x}"
                ) from err
            finally:
                self._pending.pop(seq, None)

    def _write_sync(self, wire: bytes) -> None:
        ser = self._serial
        if ser is None or not ser.is_open:
            raise OSError("Dongle serial port closed")
        ser.write(wire)
        ser.flush()

    async def _reader_loop(self) -> None:
        decoder = FrameDecoder()
        loop = asyncio.get_running_loop()
        try:
            while not self._closing and self._serial is not None and self._serial.is_open:
                chunk = await loop.run_in_executor(None, self._read_chunk_sync)
                if not chunk:
                    await asyncio.sleep(0.005)
                    continue
                for msg_type, seq, payload in decoder.feed(chunk):
                    self._handle_dongle_message(msg_type, seq, payload)
        except asyncio.CancelledError:
            raise
        except Exception as err:
            if not self._closing:
                self._logger.warning(
                    "Casambi RF Mesh Dongle link lost on %s (%s: %s)",
                    self._port,
                    type(err).__name__,
                    err,
                )
                self._connectionState = ConnectionState.NONE
                ser = self._serial
                self._serial = None
                if ser is not None:
                    with contextlib.suppress(Exception):
                        ser.close()
                for fut in list(self._pending.values()):
                    if not fut.done():
                        fut.set_exception(err)
                self._pending.clear()
                self._disconnectedCallback()

    def _read_chunk_sync(self) -> bytes:
        ser = self._serial
        if ser is None or not ser.is_open:
            raise OSError("Dongle serial port closed")
        return ser.read(256)

    def _handle_dongle_message(self, msg_type: int, seq: int, payload: bytes) -> None:
        if msg_type in (EVT_PONG, EVT_ACK, EVT_TX_DONE, EVT_STATS):
            fut = self._pending.get(seq)
            if fut is not None and not fut.done():
                fut.set_result((msg_type, payload))
            return

        if msg_type == EVT_RX_FRAME:
            try:
                rx = decode_rx_frame(payload)
            except ValueError:
                self._logger.debug("Malformed EVT_RX_FRAME from dongle.")
                return
            self._process_rx_frame(rx)

    def _process_rx_frame(self, rx: DongleRxFrame) -> None:
        if self._radioParams is None or not rx.crc_ok:
            return
        if rx.rxmatch != 0:
            # Logical address 4 = BLE Adv (e.g., EnOcean switches); mesh frames use addr 0.
            return

        self._inPacketCount += 1
        arrival_seq = self._inPacketCount

        try:
            mesh_pkt = decrypt_mesh_packet(
                rx.pdu,
                uuid_6b=self._radioParams.uuid_6b,
                mesh_key=self._radioParams.mesh_key,
            )
        except InvalidSignature:
            self._emit_receive_diag(
                arrival_seq=arrival_seq,
                packet_seq=None,
                wire_length=len(rx.pdu),
                verified=False,
                packet_type=None,
            )
            return
        except ValueError:
            return

        self._peerRssi[mesh_pkt.src_unit] = rx.rssi_dbm

        # Map RF mesh pkt_type into the equivalent GATT diagnostic packet_type
        # (6 = UnitState, 7 = Invocation) so HA's receive diagnostics stay uniform.
        diag_ptype = (
            7
            if mesh_pkt.pkt_type in (MESH_PKT_INVOCATIONS, MESH_PKT_STATE_AND_INVOCATIONS)
            else 6
            if mesh_pkt.pkt_type in (MESH_PKT_UNIT_STATE, MESH_PKT_SLEEP_STATE)
            else mesh_pkt.pkt_type
        )
        pkt_seq32 = mesh_pkt.seq & 0x7FFFFFFF
        self._emit_receive_diag(
            arrival_seq=arrival_seq,
            packet_seq=pkt_seq32,
            wire_length=len(rx.pdu),
            verified=True,
            packet_type=diag_ptype,
            rf_rssi_dbm=rx.rssi_dbm,
            rf_channel_mhz=rx.freq_mhz,
        )

        self._currentRxMetadata = {
            "rf_rssi_dbm": rx.rssi_dbm,
            "rf_channel_mhz": rx.freq_mhz,
            "rf_src_unit": mesh_pkt.src_unit,
        }
        try:
            if mesh_pkt.pkt_type == MESH_PKT_UNIT_STATE:
                _, records = parse_mesh_pkt_type1(mesh_pkt.plaintext)
                for rec in records:
                    self._dispatch_unit_state(rec.to_callback_dict(), state_seq=rec.state_seq)

            elif mesh_pkt.pkt_type == MESH_PKT_HEARTBEAT:
                hb = parse_mesh_pkt_type2(mesh_pkt.plaintext)
                if hb is not None:
                    self._peerChallenges[mesh_pkt.src_unit] = hb.challenge

            elif mesh_pkt.pkt_type == MESH_PKT_INVOCATIONS:
                parsed = parse_mesh_pkt_type3(mesh_pkt.plaintext)
                if parsed is not None:
                    _, inv_bytes = parsed
                    if inv_bytes:
                        self._dispatch_invocations(inv_bytes, pkt_seq32, arrival_seq, rx.pdu)

            elif mesh_pkt.pkt_type == MESH_PKT_SLEEP_STATE:
                state_bytes = parse_mesh_pkt_type4(mesh_pkt.plaintext)
                if state_bytes:
                    self._dispatch_unit_state(
                        {
                            "id": mesh_pkt.src_unit,
                            "online": True,
                            "on": True,
                            "state": state_bytes,
                            "flags": 0x03,
                            "prio": 0,
                            "state_len": len(state_bytes),
                            "padding_len": 0,
                            "con": 0,
                            "sid": 0,
                            "extra_byte": 0xFF,
                            "extra_float": 1.0,
                        },
                        state_seq=None,
                    )

            elif mesh_pkt.pkt_type == MESH_PKT_STATE_AND_INVOCATIONS:
                _, rec, inv_bytes = parse_mesh_pkt_type9(mesh_pkt.plaintext)
                if rec is not None:
                    self._dispatch_unit_state(rec.to_callback_dict(), state_seq=rec.state_seq)
                if inv_bytes:
                    self._dispatch_invocations(inv_bytes, pkt_seq32, arrival_seq, rx.pdu)
        finally:
            self._currentRxMetadata = None

    def _dispatch_unit_state(
        self, state_dict: dict[str, Any], *, state_seq: int | None
    ) -> None:
        unit_id = state_dict["id"]
        if state_seq is not None:
            prev = self._lastPeerStateSeq.get(unit_id)
            if prev is not None and prev == state_seq:
                return
            self._lastPeerStateSeq[unit_id] = state_seq
        self._dataCallback(IncommingPacketType.UnitState, state_dict)

    def _dispatch_invocations(
        self,
        inv_bytes: bytes,
        packet_seq: int,
        arrival_seq: int,
        raw_pdu: bytes,
    ) -> None:
        if self._invocationCallback is not None:
            try:
                self._invocationCallback(inv_bytes, packet_seq, arrival_seq)
            except Exception:
                self._logger.error(
                    "Exception in invocationCallback on dongle RX; continuing switch decode.",
                    exc_info=True,
                )

        events, stats = self._switchDecoder.decode(
            inv_bytes,
            packet_seq=packet_seq,
            raw_packet=raw_pdu,
            arrival_sequence=arrival_seq,
        )
        if self._receiveDiagnosticCallback is not None:
            self._receiveDiagnosticCallback(
                {
                    "stage": "switch_decode",
                    "arrival_sequence": arrival_seq,
                    "packet_sequence": packet_seq,
                    "frames": stats.frames_total,
                    "button_frames": stats.frames_button,
                    "input_frames": stats.frames_input,
                    "ignored_frames": stats.frames_ignored,
                    "legacy_emitted": stats.events_emitted,
                    "suppressed_copies": stats.events_suppressed_copies,
                    "suppressed_paired": stats.events_suppressed_paired,
                }
            )
        for ev in events:
            if "flags" not in ev:
                ev["flags"] = ev.get("invocation_flags")
            self._dataCallback(IncommingPacketType.SwitchEvent, ev)

    def _emit_receive_diag(
        self,
        *,
        arrival_seq: int,
        packet_seq: int | None,
        wire_length: int,
        verified: bool,
        packet_type: int | None,
        rf_rssi_dbm: int | None = None,
        rf_channel_mhz: int | None = None,
    ) -> None:
        if self._receiveDiagnosticCallback is not None:
            payload: dict[str, Any] = {
                "stage": "evo_receive",
                "arrival_sequence": arrival_seq,
                "packet_sequence": packet_seq,
                "wire_length": wire_length,
                "verified": verified,
                "packet_type": packet_type,
            }
            if rf_rssi_dbm is not None:
                payload["rf_rssi_dbm"] = rf_rssi_dbm
            if rf_channel_mhz is not None:
                payload["rf_channel_mhz"] = rf_channel_mhz
            self._receiveDiagnosticCallback(payload)
