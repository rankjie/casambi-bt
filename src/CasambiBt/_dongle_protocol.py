"""Binary COBS + CRC16-CCITT protocol shared with the nRF52840 Mesh Dongle firmware."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Final

PROTO_VERSION: Final[int] = 1

# Host -> Dongle commands (mirrors firmware/nrf52840_mdk_dongle/src/host_proto.h)
CMD_PING: Final[int] = 0x01
CMD_SET_CONFIG: Final[int] = 0x02
CMD_TX_FRAME: Final[int] = 0x03
CMD_STOP: Final[int] = 0x04
CMD_GET_STATS: Final[int] = 0x05

# Dongle -> Host events
EVT_PONG: Final[int] = 0x81
EVT_ACK: Final[int] = 0x82
EVT_RX_FRAME: Final[int] = 0x83
EVT_TX_DONE: Final[int] = 0x84
EVT_STATS: Final[int] = 0x85

STATUS_OK: Final[int] = 0x00
STATUS_ERR_INVALID: Final[int] = 0x01
STATUS_ERR_TX_DISABLED: Final[int] = 0x02
STATUS_ERR_BUSY: Final[int] = 0x03
STATUS_ERR_NOT_READY: Final[int] = 0x04

CFG_FLAG_BLE_ADV_RX: Final[int] = 1 << 0
CFG_FLAG_ENABLE_TX: Final[int] = 1 << 1
CFG_FLAG_LED_ENABLE: Final[int] = 1 << 2

CAP_MESH_RX: Final[int] = 1 << 0
CAP_MESH_TX: Final[int] = 1 << 1
CAP_BLE_ADV_RX: Final[int] = 1 << 2

BOARD_NAMES: Final[dict[int, str]] = {
    1: "nrf52840_mdk_usb_dongle",
    2: "nrf52840dongle_nrf52840",
}


def crc16_ccitt(data: bytes) -> int:
    """Compute CRC16-CCITT (poly=0x1021, init=0xFFFF)."""
    crc = 0xFFFF
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            if crc & 0x8000:
                crc = ((crc << 1) ^ 0x1021) & 0xFFFF
            else:
                crc = (crc << 1) & 0xFFFF
    return crc


def cobs_encode(data: bytes) -> bytes:
    """Consistent Overhead Byte Stuffing (output contains no 0x00 bytes)."""
    out = bytearray()
    code_idx = 0
    out.append(0)
    code = 1
    for byte in data:
        if byte == 0:
            out[code_idx] = code
            code_idx = len(out)
            out.append(0)
            code = 1
        else:
            out.append(byte)
            code += 1
            if code == 0xFF:
                out[code_idx] = code
                code_idx = len(out)
                out.append(0)
                code = 1
    out[code_idx] = code
    return bytes(out)


def cobs_decode(data: bytes) -> bytes:
    """Decode one COBS-encoded frame (without the trailing 0x00 delimiter)."""
    if not data:
        raise ValueError("Empty COBS frame")
    out = bytearray()
    idx = 0
    length = len(data)
    while idx < length:
        code = data[idx]
        if code == 0:
            raise ValueError("Unexpected zero byte in COBS frame")
        idx += 1
        copy_len = code - 1
        if idx + copy_len > length:
            raise ValueError("Truncated COBS frame")
        chunk = data[idx : idx + copy_len]
        if 0 in chunk:
            raise ValueError("Zero byte inside COBS literal run")
        out.extend(chunk)
        idx += copy_len
        if code < 0xFF and idx < length:
            out.append(0)
    return bytes(out)


def pack_frame(msg_type: int, seq: int, payload: bytes = b"") -> bytes:
    """Pack [msg_type][seq][payload][crc16_le] -> COBS + 0x00 delimiter."""
    raw = bytes([msg_type & 0xFF, seq & 0xFF]) + payload
    crc = crc16_ccitt(raw)
    return cobs_encode(raw + struct.pack("<H", crc)) + b"\x00"


def unpack_frame(encoded: bytes) -> tuple[int, int, bytes]:
    """Decode one COBS buffer (without trailing 0x00) and verify CRC16."""
    raw = cobs_decode(encoded)
    if len(raw) < 4:
        raise ValueError(f"Decoded frame too short ({len(raw)} bytes)")
    got_crc = struct.unpack_from("<H", raw, len(raw) - 2)[0]
    exp_crc = crc16_ccitt(raw[:-2])
    if got_crc != exp_crc:
        raise ValueError(f"CRC16 mismatch (got 0x{got_crc:04x}, expected 0x{exp_crc:04x})")
    return raw[0], raw[1], raw[2:-2]


class FrameDecoder:
    """Incremental USB-CDC byte-stream splitter for 0x00-delimited COBS frames."""

    def __init__(self, max_frame_bytes: int = 512) -> None:
        self._buf = bytearray()
        self._max_frame_bytes = max_frame_bytes
        self._overflow = False
        self.dropped_frames = 0

    def feed(self, chunk: bytes) -> list[tuple[int, int, bytes]]:
        frames: list[tuple[int, int, bytes]] = []
        for byte in chunk:
            if byte == 0:
                if self._overflow:
                    self._overflow = False
                    self._buf.clear()
                elif self._buf:
                    raw_enc = bytes(self._buf)
                    self._buf.clear()
                    try:
                        frames.append(unpack_frame(raw_enc))
                    except ValueError:
                        # Discard corrupted framing cleanly and resync on next 0x00.
                        self.dropped_frames += 1
            elif not self._overflow:
                if len(self._buf) < self._max_frame_bytes:
                    self._buf.append(byte)
                else:
                    self._buf.clear()
                    self._overflow = True
                    self.dropped_frames += 1
        return frames


@dataclass(frozen=True, slots=True)
class DonglePong:
    proto_version: int
    fw_major: int
    fw_minor: int
    board_id: int
    capabilities: int

    @property
    def board_name(self) -> str:
        return BOARD_NAMES.get(self.board_id, f"board_{self.board_id}")

    @property
    def firmware_version(self) -> str:
        return f"{self.fw_major}.{self.fw_minor}"


@dataclass(frozen=True, slots=True)
class DongleRxFrame:
    timestamp_us: int
    freq_offset: int
    rssi_dbm: int
    rxmatch: int
    flags: int
    pdu: bytes

    @property
    def freq_mhz(self) -> int:
        return 2400 + self.freq_offset

    @property
    def crc_ok(self) -> bool:
        return bool(self.flags & 0x01)


@dataclass(frozen=True, slots=True)
class DongleStats:
    rx_ok: int
    rx_crc_err: int
    rx_dropped: int
    tx_ok: int
    tx_err: int
    uptime_ms: int


def encode_set_config(
    *,
    uuid_6b: bytes,
    ch0_freq: int,
    ch1_freq: int,
    radio_mode: int,
    flags: int = CFG_FLAG_ENABLE_TX | CFG_FLAG_LED_ENABLE,
    dwell_ms: int = 15,
    tx_power: int = 4,
) -> bytes:
    """Build CMD_SET_CONFIG 13-byte payload."""
    if len(uuid_6b) != 6:
        raise ValueError("uuid_6b must be 6 bytes")
    return uuid_6b + struct.pack(
        "<BBBBHb",
        ch0_freq & 0xFF,
        ch1_freq & 0xFF,
        radio_mode & 0xFF,
        flags & 0xFF,
        dwell_ms & 0xFFFF,
        max(-40, min(8, int(tx_power))),
    )


def encode_tx_frame(
    pdu: bytes,
    *,
    channel_mask: int = 0x03,
    repeat_count: int = 3,
    repeat_interval_ms: int = 12,
) -> bytes:
    """Build CMD_TX_FRAME payload."""
    return (
        struct.pack(
            "<BBH",
            channel_mask & 0xFF,
            max(1, min(10, int(repeat_count))),
            repeat_interval_ms & 0xFFFF,
        )
        + pdu
    )


def decode_pong(payload: bytes) -> DonglePong:
    if len(payload) < 5:
        raise ValueError("EVT_PONG payload too short")
    return DonglePong(*struct.unpack_from("<BBBBB", payload, 0))


def decode_rx_frame(payload: bytes) -> DongleRxFrame:
    if len(payload) < 8:
        raise ValueError("EVT_RX_FRAME payload too short")
    ts_us, freq, rssi, rxmatch, flags = struct.unpack_from("<IBbBB", payload, 0)
    return DongleRxFrame(
        timestamp_us=ts_us,
        freq_offset=freq,
        rssi_dbm=rssi,
        rxmatch=rxmatch,
        flags=flags,
        pdu=payload[8:],
    )


def decode_stats(payload: bytes) -> DongleStats:
    if len(payload) < 24:
        raise ValueError("EVT_STATS payload too short")
    return DongleStats(*struct.unpack_from("<IIIIII", payload, 0))
