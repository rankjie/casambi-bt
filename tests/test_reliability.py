"""Comprehensive reliability, deadlock, timeout, corruption, and fault-injection tests for CasambiBt."""

from __future__ import annotations

import asyncio
import json
import sys
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import AsyncMock, Mock, patch

import httpx
from bleak import BleakClient
from bleak.backends.device import BLEDevice
from bleak.exc import BleakError

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from CasambiBt import Casambi  # noqa: E402
from CasambiBt._cache import Cache, _cacheLock  # noqa: E402
from CasambiBt._client import (  # noqa: E402
    CALLBACK_QUEUE_MAXSIZE,
    CasambiClient,
    ConnectionState,
    IncommingPacketType,
    ProtocolMode,
)
from CasambiBt._encryption import Encryptor  # noqa: E402
from CasambiBt._keystore import KeyStore  # noqa: E402
from CasambiBt._network import Network, _NetworkSession  # noqa: E402
from CasambiBt._switch_events import (  # noqa: E402
    MAX_SEEN_INVOCATIONS,
    SwitchEventStreamDecoder,
)
from CasambiBt._unit import (  # noqa: E402
    ColorSource,
    Scene,
    Unit,
    UnitControl,
    UnitControlType,
    UnitState,
    UnitType,
)
from CasambiBt.errors import (  # noqa: E402
    BluetoothError,
    ConnectionStateError,
    ProtocolError,
)


class _DummyNetwork:
    protocolVersion = 11
    _networkRevision = 1
    _networkName = "ReliabilityNet"
    _id = "net-rel"

    def __init__(self, *, has_key: bool = True) -> None:
        self._has_key = has_key
        self.keyStore = SimpleNamespace(
            getKey=lambda: SimpleNamespace(id=1, key=b"\x11" * 16) if has_key else None
        )
        self.units: list[Unit] = []

    def classicVisitorKey(self) -> bytes | None:
        return b"\x22" * 16

    def classicManagerKey(self) -> bytes | None:
        return b"\x33" * 16

    def isManager(self) -> bool:
        return False


def _make_unit(
    device_id: int = 1,
    *,
    controls: list[UnitControl] | None = None,
    state_length: int = 2,
    event_profile: dict[str, Any] | None = None,
) -> Unit:
    ut = UnitType(
        id=9001,
        model="TestLight",
        manufacturer="Casambi",
        mode="Dimmer",
        stateLength=state_length,
        controls=controls
        or [
            UnitControl(UnitControlType.DIMMER, 0, 8, 0, False),
            UnitControl(UnitControlType.COLORSOURCE, 8, 2, 0, False),
        ],
        eventProfile=event_profile,
    )
    return Unit(
        _typeId=ut.id,
        deviceId=device_id,
        uuid=f"unit-{device_id}",
        address=f"00:00:00:00:00:{device_id:02x}",
        name=f"Light {device_id}",
        firmwareVersion="1.0",
        unitType=ut,
    )


class HandshakeAndTimeoutReliabilityTest(unittest.IsolatedAsyncioTestCase):
    """Verify EVO handshake and BLE ops never hang or leak on faults."""

    async def test_auth_invalid_signature_does_not_deadlock(self) -> None:
        """Invalid MAC on auth response must wake authenticate() and raise ProtocolError."""
        network = cast(Network, _DummyNetwork())
        client = CasambiClient("AA:BB:CC:DD:EE:01", lambda *_: None, lambda: None, network)
        client._connectionState = ConnectionState.KEY_EXCHANGED
        client._nonce = bytes(range(16))
        client._transportKey = bytearray(range(16))
        client._encryptor = Encryptor(bytes(range(16)))
        client._handshakeTimeout = 1.0

        class Gatt:
            is_connected = True

            async def write_gatt_char(self, _uuid: str, _data: bytes) -> None:
                # Immediately deliver a corrupted 24-byte auth response.
                client._authNofityCallback(cast(Any, None), b"\x01\x00\x00\x00" + b"\xff" * 20)

        client._gattClient = cast(BleakClient, Gatt())
        with self.assertRaises(ProtocolError):
            await asyncio.wait_for(client.authenticate(), timeout=0.5)

    async def test_auth_short_packet_does_not_deadlock(self) -> None:
        """Truncated (<4 byte) auth notification must not raise ValueError and hang authenticate()."""
        network = cast(Network, _DummyNetwork())
        client = CasambiClient("AA:BB:CC:DD:EE:01", lambda *_: None, lambda: None, network)
        client._connectionState = ConnectionState.KEY_EXCHANGED
        client._nonce = bytes(range(16))
        client._transportKey = bytearray(range(16))
        client._encryptor = Encryptor(bytes(range(16)))
        client._handshakeTimeout = 1.0

        class Gatt:
            is_connected = True

            async def write_gatt_char(self, _uuid: str, _data: bytes) -> None:
                client._authNofityCallback(cast(Any, None), b"\x01\x02")

        client._gattClient = cast(BleakClient, Gatt())
        with self.assertRaises(ProtocolError):
            await asyncio.wait_for(client.authenticate(), timeout=0.5)

    async def test_authenticate_times_out_when_device_silent(self) -> None:
        """Silent BLE node during authenticate() must time out cleanly."""
        network = cast(Network, _DummyNetwork())
        client = CasambiClient("AA:BB:CC:DD:EE:01", lambda *_: None, lambda: None, network)
        client._connectionState = ConnectionState.KEY_EXCHANGED
        client._nonce = bytes(range(16))
        client._transportKey = bytearray(range(16))
        client._encryptor = Encryptor(bytes(range(16)))
        client._handshakeTimeout = 0.05

        class Gatt:
            is_connected = True

            async def write_gatt_char(self, _uuid: str, _data: bytes) -> None:
                return

        client._gattClient = cast(BleakClient, Gatt())
        with self.assertRaises(ProtocolError):
            await asyncio.wait_for(client.authenticate(), timeout=0.5)

    async def test_exchange_key_times_out_when_device_silent(self) -> None:
        """Silent BLE node after start_notify must time out instead of hanging forever."""
        network = cast(Network, _DummyNetwork())
        client = CasambiClient("AA:BB:CC:DD:EE:01", lambda *_: None, lambda: None, network)
        client._connectionState = ConnectionState.CONNECTED
        client._handshakeTimeout = 0.05

        class Gatt:
            is_connected = True

            async def read_gatt_char(self, _uuid: str) -> bytes:
                return b"\x01\x0b\x9e\x00\x18\x00\xf0" + bytes(16)

            async def start_notify(self, *_args: Any, **_kwargs: Any) -> None:
                return

        client._gattClient = cast(BleakClient, Gatt())
        with self.assertRaises(ProtocolError):
            await asyncio.wait_for(client.exchangeKey(), timeout=0.5)

    async def test_exchange_key_malformed_and_out_of_order_packets_never_deadlock(self) -> None:
        """Empty, truncated, invalid-curve, or out-of-order packets fail fast."""
        network = cast(Network, _DummyNetwork())
        for payload in (b"", b"\x02\x01\x02", b"\x02" + bytes(64), b"\x03", b"\x99"):
            with self.subTest(payload=payload.hex()):
                client = CasambiClient(
                    "AA:BB:CC:DD:EE:01", lambda *_: None, lambda: None, network
                )
                client._connectionState = ConnectionState.CONNECTED
                client._handshakeTimeout = 1.0

                class Gatt:
                    is_connected = True

                    async def read_gatt_char(self, _uuid: str) -> bytes:
                        return b"\x01\x0b\x9e\x00\x18\x00\xf0" + bytes(16)

                    async def start_notify(self, *_args: Any, **_kwargs: Any) -> None:
                        client._exchNofityCallback(cast(Any, None), payload)

                client._gattClient = cast(BleakClient, Gatt())
                with self.assertRaises(ProtocolError):
                    await asyncio.wait_for(client.exchangeKey(), timeout=0.5)

    async def test_connect_probe_failure_cleans_up_gatt_and_callback_task(self) -> None:
        """If GATT probing fails after BLE connect, _gattClient and _callbackTask must be cleaned up."""
        network = cast(Network, _DummyNetwork())
        device = BLEDevice("AA:BB:CC:DD:EE:01", "Node", {})
        client = CasambiClient(device, lambda *_: None, lambda: None, network)
        gatt = Mock()
        gatt.is_connected = True
        gatt.read_gatt_char = AsyncMock(side_effect=BleakError("Characteristic missing"))
        gatt.disconnect = AsyncMock()

        with (
            patch("CasambiBt._client.close_stale_connections", new=AsyncMock()),
            patch("CasambiBt._client.establish_connection", new=AsyncMock(return_value=gatt)),
            self.assertRaises(ProtocolError),
        ):
            await client.connect()

        self.assertEqual(client._connectionState, ConnectionState.NONE)
        self.assertIsNone(client._callbackTask)
        self.assertIsNone(client._gattClient)
        gatt.disconnect.assert_awaited_once()

    async def test_connect_client_disconnects_on_bluetooth_or_cancel_error(self) -> None:
        """Casambi._connectClient must clean up on BluetoothError and CancelledError too."""
        for exc_cls in (BluetoothError, asyncio.CancelledError, RuntimeError):
            with self.subTest(exc=exc_cls.__name__):
                casa = Casambi()
                mock_client = Mock()
                mock_client.protocolMode = ProtocolMode.EVO
                mock_client.connect = AsyncMock()
                mock_client.exchangeKey = AsyncMock(side_effect=exc_cls("boom"))
                mock_client.disconnect = AsyncMock()
                casa._casaClient = mock_client

                with self.assertRaises(exc_cls):
                    await casa._connectClient()
                mock_client.disconnect.assert_awaited_once()


class TransportAndDisconnectReliabilityTest(unittest.IsolatedAsyncioTestCase):
    """Verify disconnect safety, write failure recovery, and concurrent send serialization."""

    async def test_stale_bleak_client_disconnect_is_ignored(self) -> None:
        """Late disconnect callback from a replaced BleakClient must not kill the new link."""
        disconnected = Mock()
        client = CasambiClient(
            "AA:BB:CC:DD:EE:01", lambda *_: None, disconnected, cast(Network, _DummyNetwork())
        )
        old_gatt = Mock(is_connected=False)
        new_gatt = Mock(is_connected=True)
        client._gattClient = new_gatt
        client._connectionState = ConnectionState.AUTHENTICATED

        client._on_disconnect(old_gatt)

        self.assertEqual(client._connectionState, ConnectionState.AUTHENTICATED)
        disconnected.assert_not_called()

    async def test_intentional_disconnect_does_not_fire_disconnect_callback(self) -> None:
        """Bleak invoking _on_disconnect during intentional disconnect() must not trigger reconnect."""
        disconnected = Mock()
        client = CasambiClient(
            "AA:BB:CC:DD:EE:01", lambda *_: None, disconnected, cast(Network, _DummyNetwork())
        )
        client._connectionState = ConnectionState.AUTHENTICATED

        class Gatt:
            is_connected = True

            async def disconnect(self) -> None:
                self.is_connected = False
                client._on_disconnect(cast(BleakClient, self))

        client._gattClient = cast(BleakClient, Gatt())
        await client.disconnect()

        disconnected.assert_not_called()
        self.assertEqual(client._connectionState, ConnectionState.NONE)

    async def test_disconnect_bounds_wedged_gatt_disconnect(self) -> None:
        """A hanging gattClient.disconnect() must time out cleanly."""
        client = CasambiClient(
            "AA:BB:CC:DD:EE:01", lambda *_: None, lambda: None, cast(Network, _DummyNetwork())
        )
        client._connectionState = ConnectionState.AUTHENTICATED
        client._disconnectTimeout = 0.05

        class HungGatt:
            is_connected = True

            async def disconnect(self) -> None:
                await asyncio.sleep(10)

        client._gattClient = cast(BleakClient, HungGatt())
        await asyncio.wait_for(client.disconnect(), timeout=0.5)
        self.assertEqual(client._connectionState, ConnectionState.NONE)
        self.assertIsNone(client._gattClient)

    async def test_write_not_connected_raises_and_notifies_instead_of_swallowing(self) -> None:
        """BleakError('Not connected') and empty BleakError() must NEVER be silently swallowed."""
        for err in (BleakError("Not connected"), BleakError(), TimeoutError("stuck")):
            with self.subTest(err=repr(err)):
                disconnected = Mock()
                client = CasambiClient(
                    "AA:BB:CC:DD:EE:01",
                    lambda *_: None,
                    disconnected,
                    cast(Network, _DummyNetwork()),
                )
                client._connectionState = ConnectionState.AUTHENTICATED
                client._protocolMode = ProtocolMode.EVO
                client._nonce = bytes(range(16))
                client._encryptor = Encryptor(bytes(range(16)))
                client._outPacketCount = 5

                gatt = Mock()
                gatt.is_connected = False if isinstance(err, BleakError) and not err.args else True
                gatt.write_gatt_char = AsyncMock(side_effect=err)
                gatt.disconnect = AsyncMock()
                client._gattClient = gatt

                with self.assertRaises(ConnectionStateError):
                    await client.send(b"\x01\x02\x03")

                self.assertEqual(client._connectionState, ConnectionState.NONE)
                # Packet counter must NOT advance on failed write.
                self.assertEqual(client._outPacketCount, 5)
                disconnected.assert_called_once()

    async def test_concurrent_sends_serialize_reconnect_once(self) -> None:
        """Multiple concurrent commands hitting a dropped link trigger only ONE reconnect."""
        casa = Casambi()
        network = _DummyNetwork()
        unit = _make_unit(1)
        network.units = [unit]
        casa._casaNetwork = cast(Network, network)

        reconnect_calls = 0
        sent_packets: list[bytes] = []
        connected_flag = False

        class FakeClient:
            protocolMode = ProtocolMode.EVO

            @property
            def _connectionState(self) -> ConnectionState:
                return ConnectionState.AUTHENTICATED if connected_flag else ConnectionState.NONE

            async def send(self, pkt: bytes) -> None:
                if not connected_flag:
                    raise ConnectionStateError(ConnectionState.AUTHENTICATED, ConnectionState.NONE)
                sent_packets.append(pkt)

        async def fake_connect_client() -> None:
            nonlocal reconnect_calls, connected_flag
            reconnect_calls += 1
            await asyncio.sleep(0.02)
            connected_flag = True

        casa._casaClient = cast(CasambiClient, FakeClient())
        with patch.object(casa, "_connectClient", side_effect=fake_connect_client):
            await asyncio.gather(*(casa.setLevel(unit, lvl) for lvl in (10, 20, 30, 40, 50)))

        self.assertEqual(reconnect_calls, 1)
        self.assertEqual(len(sent_packets), 5)

    async def test_classic_send_serializes_sequence_and_retries_once(self) -> None:
        """Classic commands retry cleanly after ConnectionStateError(got=NONE)."""
        casa = Casambi()
        connected_flag = False
        reconnects = 0
        sent: list[bytes] = []

        class StubClassic:
            protocolMode = ProtocolMode.CLASSIC

            @property
            def _connectionState(self) -> ConnectionState:
                return ConnectionState.AUTHENTICATED if connected_flag else ConnectionState.NONE

            def buildClassicCommand(self, ordinal: int, payload: bytes, **_: Any) -> bytes:
                return bytes([ordinal]) + payload

            async def send(self, cmd: bytes) -> None:
                if not connected_flag:
                    raise ConnectionStateError(ConnectionState.AUTHENTICATED, ConnectionState.NONE)
                sent.append(cmd)

        async def fake_connect() -> None:
            nonlocal reconnects, connected_flag
            reconnects += 1
            connected_flag = True

        casa._casaClient = cast(CasambiClient, StubClassic())
        with patch.object(casa, "_connectClient", side_effect=fake_connect):
            await casa.switchToScene(Scene(sceneId=3, name="Evening"))

        self.assertEqual(reconnects, 1)
        self.assertEqual(len(sent), 1)

    async def test_disconnect_client_preserves_network_metadata(self) -> None:
        """disconnectClient() closes only BLE transport while keeping units & networkId intact."""
        casa = Casambi()
        network = _DummyNetwork()
        network.units = [_make_unit(4)]
        casa._casaNetwork = cast(Network, network)
        mock_client = Mock(disconnect=AsyncMock())
        casa._casaClient = mock_client

        await casa.disconnectClient()

        mock_client.disconnect.assert_awaited_once()
        self.assertIsNone(casa._casaClient)
        self.assertEqual(casa.networkId, "net-rel")
        self.assertEqual(casa.networkName, "ReliabilityNet")
        self.assertEqual(len(casa.units), 1)

    async def test_own_http_client_recreated_after_disconnect(self) -> None:
        """Calling disconnect() clears owned AsyncClient so a later connect() doesn't hit closed client."""
        casa = Casambi()
        casa._httpClient = httpx.AsyncClient()
        await casa.disconnect()
        self.assertIsNone(casa._httpClient)


class CacheAndCorruptionReliabilityTest(unittest.IsolatedAsyncioTestCase):
    """Verify lock safety, atomic persistence, corrupt pickle recovery, and key rotation."""

    async def test_cache_lock_released_when_uuid_unset_or_cancelled(self) -> None:
        """Missing UUID or CancelledError inside Cache.__aenter__ must never deadlock _cacheLock."""
        with tempfile.TemporaryDirectory() as tmp:
            cache = Cache(Path(tmp) / "store")
            with self.assertRaises(ValueError):
                async with cache:
                    pass
            self.assertFalse(_cacheLock.locked())

            await cache.setUuid("aabbccddeeff")
            with (
                patch.object(
                    cache,
                    "_ensureCacheValid",
                    new=AsyncMock(side_effect=asyncio.CancelledError()),
                ),
                self.assertRaises(asyncio.CancelledError),
            ):
                async with cache:
                    pass
            self.assertFalse(_cacheLock.locked())

    async def test_corrupt_pickles_recover_gracefully(self) -> None:
        """Corrupted session.pck, types.pck, and keys.pck must not brick Network.load()."""
        with tempfile.TemporaryDirectory() as tmp:
            cache_dir = Path(tmp) / "store"
            cache = Cache(cache_dir)
            await cache.setUuid("112233445566")
            async with cache as path:
                (Path(path) / "session.pck").write_bytes(b"\x80\x04corrupt")
                (Path(path) / "types.pck").write_bytes(b"not-a-pickle")
                (Path(path) / "keys.pck").write_bytes(b"")

            net = Network("112233445566", httpx.AsyncClient(), cache)
            try:
                await net.load()
                self.assertFalse(net.authenticated())
                self.assertEqual(net.unitTypes(), {})
                self.assertIsNone(net.keyStore.getKey())
            finally:
                await net._httpClient.aclose()

    async def test_legacy_naive_utc_session_and_types_remain_compatible(self) -> None:
        """Existing on-disk naive UTC datetimes compare safely with aware UTC now()."""
        future_naive = datetime.now() + timedelta(days=1)
        past_naive = datetime(2020, 1, 1, 0, 0, 0)
        self.assertFalse(
            _NetworkSession("tok", "net", True, 1, future_naive).expired()
        )
        self.assertTrue(_NetworkSession("tok", "net", True, 1, past_naive).expired())

    async def test_keystore_updates_rotated_key_same_id(self) -> None:
        """Key rotation with the same key ID updates the stored key instead of keeping stale bytes."""
        with tempfile.TemporaryDirectory() as tmp:
            cache = Cache(Path(tmp) / "store")
            await cache.setUuid("112233445566")
            ks = KeyStore(cache)
            await ks.load()
            await ks.addKey({"id": 1, "type": 1, "role": 3, "name": "k", "key": "11" * 16})
            await ks.addKey({"id": 1, "type": 1, "role": 3, "name": "k", "key": "22" * 16})
            key = ks.getKey()
            assert key is not None
            self.assertEqual(key.key, b"\x22" * 16)

    async def test_clear_session_preserves_offline_network_and_keys(self) -> None:
        """clearSession() deletes only session.pck while keeping offline configuration intact."""
        with tempfile.TemporaryDirectory() as tmp:
            cache_dir = Path(tmp) / "store"
            cache = Cache(cache_dir)
            await cache.setUuid("112233445566")
            async with cache as path:
                p = Path(path)
                (p / "session.pck").write_bytes(b"session")
                (p / "keys.pck").write_bytes(b"keys")
                (p / "networkid").write_text("net-1")
                (p / "net-1.json").write_text(json.dumps({"network": {"revision": 1}}))

            casa = Casambi(cachePath=cache_dir)
            await casa.clearSession("11:22:33:44:55:66")

            net_dir = cache_dir / "112233445566"
            self.assertFalse((net_dir / "session.pck").exists())
            self.assertTrue((net_dir / "keys.pck").exists())
            self.assertTrue((net_dir / "networkid").exists())
            self.assertTrue((net_dir / "net-1.json").exists())


class ParsingAndCallbackIsolationTest(unittest.TestCase):
    """Verify malformed frames and consumer errors never break live control/events."""

    def test_network_event_decoder_failure_never_blocks_unit_callbacks(self) -> None:
        """A unit missing eventProfile must still deliver live unitChangedCallbacks."""
        casa = Casambi()
        network = _DummyNetwork()
        unit = _make_unit(5, event_profile=None)
        network.units = [unit]
        casa._casaNetwork = cast(Network, network)

        received_units: list[int] = []
        casa.registerNetworkEventHandler(lambda _ev: None)
        casa.registerUnitChangedHandler(lambda u: received_units.append(u.deviceId))

        casa._dataCallback(
            IncommingPacketType.UnitState,
            {"id": 5, "on": True, "online": True, "state": b"\x80\x00"},
        )
        self.assertEqual(received_units, [5])
        assert unit.state is not None
        self.assertEqual(unit.state.dimmer, 0x80)

    def test_invocation_callback_error_never_drops_switch_events(self) -> None:
        """An exception in _invocationCallback must not stop _switchDecoder from emitting events."""
        emitted: list[dict[str, Any]] = []

        def broken_invocation(*_args: Any) -> None:
            raise RuntimeError("viewer failure")

        client = CasambiClient(
            "AA:BB:CC:DD:EE:01",
            lambda pt, data: emitted.append(data) if pt == IncommingPacketType.SwitchEvent else None,
            lambda: None,
            cast(Network, _DummyNetwork()),
            invocationCallback=broken_invocation,
        )
        # Valid ButtonEvent1 press for unit 32 (payload 89 00 01).
        payload = bytes.fromhex("08031e204820060009890001")
        client._parseSwitchEvent(payload, packet_seq=1, raw_packet=b"\x00")
        self.assertEqual(len(emitted), 1)
        self.assertEqual(emitted[0]["unit_id"], 32)
        self.assertEqual(emitted[0]["event"], "button_press")

    def test_truncated_unit_state_packet_does_not_corrupt_state(self) -> None:
        """Truncated EVO type-6 state record must be rejected rather than emitting short state."""
        emitted: list[dict[str, Any]] = []
        client = CasambiClient(
            "AA:BB:CC:DD:EE:01",
            lambda _pt, data: emitted.append(data),
            lambda: None,
            cast(Network, _DummyNetwork()),
        )
        # Declares state_len = ((0x30 >> 4) + 1) = 4 bytes, but only 1 byte follows.
        client._parseUnitStates(bytes.fromhex("050330aa"))
        self.assertEqual(emitted, [])

    def test_unit_state_handles_unknown_colorsource_and_deleters(self) -> None:
        """Unknown ColorSource wire value and slider/temperature deleters must not crash."""
        unit = _make_unit(
            1,
            controls=[
                UnitControl(UnitControlType.DIMMER, 0, 8, 0, False),
                UnitControl(UnitControlType.COLORSOURCE, 8, 2, 0, False),
                UnitControl(UnitControlType.TEMPERATURE, 16, 8, 0, False, min=2700, max=2700),
            ],
            state_length=3,
        )
        # colorsource=3 is not in ColorSource(0..2)
        unit.setStateFromBytes(bytes([0xC0, 0x03, 0x55]))
        assert unit.state is not None
        self.assertEqual(unit.state.dimmer, 0xC0)
        self.assertIsNone(unit.state.colorsource)
        self.assertEqual(ColorSource.TEMPERATURE.value, 0)

        state = UnitState()
        state.slider = 42
        del state.slider
        self.assertIsNone(state.slider)
        state.temperature = 3000
        del state.temperature
        self.assertIsNone(state.temperature)

    def test_callback_queue_overflow_is_bounded(self) -> None:
        """Excessive queued BLE notifications drop oldest instead of growing unbounded."""
        client = CasambiClient(
            "AA:BB:CC:DD:EE:01", lambda *_: None, lambda: None, cast(Network, _DummyNetwork())
        )
        client._callbackQueue = asyncio.Queue(maxsize=4)
        for idx in range(10):
            client._queueCallback(cast(Any, None), bytes([idx]))
        self.assertEqual(client._callbackQueue.qsize(), 4)
        drained = [client._callbackQueue.get_nowait()[1] for _ in range(4)]
        self.assertEqual(drained, [b"\x06", b"\x07", b"\x08", b"\x09"])
        self.assertEqual(CALLBACK_QUEUE_MAXSIZE, 2048)

    def test_switch_decoder_seen_cache_is_bounded(self) -> None:
        """Flooding unique invocations bounds _seen size."""
        decoder = SwitchEventStreamDecoder()
        for idx in range(MAX_SEEN_INVOCATIONS + 25):
            origin = idx & 0xFFFF
            frame = (
                bytes.fromhex("08031e")
                + origin.to_bytes(2, "big")
                + bytes.fromhex("20060001890001")
            )
            decoder.decode(frame, now=100.0)
        self.assertLessEqual(len(decoder._seen), MAX_SEEN_INVOCATIONS)


if __name__ == "__main__":
    unittest.main()
