from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import patch

from bleak import BleakClient
from cryptography.hazmat.primitives.asymmetric import ec

# Allow tests to run without installing the package.
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from CasambiBt._client import (  # noqa: E402
    CasambiClient,
    ConnectionState,
    IncommingPacketType,
)
from CasambiBt.errors import ProtocolError  # noqa: E402
from CasambiBt._network import Network  # noqa: E402


class _DummyNetwork:
    # Cloud protocol version can be "legacy" even when the connected device speaks EVO.
    protocolVersion = 5

    def classicVisitorKey(self) -> bytes | None:  # noqa: D401
        return None

    def classicManagerKey(self) -> bytes | None:  # noqa: D401
        return None

    def hasClassicKeys(self) -> bool:  # noqa: D401
        return False


class _StubGattClient:
    def __init__(self, resp: bytes) -> None:
        self._resp = resp

    async def read_gatt_char(self, _uuid: str) -> bytes:
        return self._resp

    async def start_notify(self, *_args, **_kwargs) -> None:
        raise AssertionError(
            "start_notify should not be called for short/invalid NodeInfo"
        )


class _DisconnectingGattClient:
    is_connected = False

    def __init__(self, client: CasambiClient) -> None:
        self._client = client

    async def read_gatt_char(self, _uuid: str) -> bytes:
        return b"\x01\x2b\x9e\x00\x18\x00\xf0" + (b"\x01" * 16)

    async def start_notify(self, *_args, **_kwargs) -> None:
        self._client._on_disconnect(self)  # noqa: SLF001


class TestLegacyProtocolHandling(unittest.TestCase):
    def test_checkProtocolVersion_legacy_warns_by_default(self) -> None:
        def cb(_: IncommingPacketType, __: dict) -> None:
            return

        c = CasambiClient("00:00:00:00:00:00", cb, lambda: None, _DummyNetwork())
        # Should not raise (we want tester logs and best-effort support).
        c._checkProtocolVersion(5, source="cloud_protocol")


class TestExchangeKeyNodeInfoGuards(unittest.IsolatedAsyncioTestCase):
    async def _run_key_exchange(
        self, *, all_invocations: bool | None = None
    ) -> tuple[CasambiClient, list[bytes], Any]:
        network = SimpleNamespace(
            protocolVersion=11, keyStore=SimpleNamespace(getKey=lambda: True)
        )
        client = CasambiClient(
            "synthetic",
            lambda *_args: None,
            lambda: None,
            cast(Network, network),
            allInvocations=all_invocations,
        )
        client._connectionState = ConnectionState.CONNECTED
        public_key = ec.derive_private_key(123456789, ec.SECP256R1()).public_key()
        written: list[bytes] = []

        class Gatt:
            async def read_gatt_char(self, _uuid: str) -> bytes:
                return b"\x01\x0b\x9e\x00\x18\x00\xf0" + bytes(16)

            async def start_notify(self, *_args: Any, **_kwargs: Any) -> None:
                client._pubKey = public_key
                client._transportKey = bytearray(range(16))
                client._notifySignal.set()

            async def write_gatt_char(self, _uuid: str, packet: bytes) -> None:
                written.append(packet)
                client._notifySignal.set()

        client._gattClient = cast(BleakClient, Gatt())
        await client.exchangeKey()
        return client, written, public_key.public_numbers()

    async def test_network_key_exchange_requests_all_invocations_by_default(
        self,
    ) -> None:
        """Default EVO handshake sets byte 66 = 0x03 (notify + full mesh mirror)."""
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("CASAMBI_BT_EVO_ALL_INVOCATIONS", None)
            client, written, numbers = await self._run_key_exchange()
        self.assertEqual(client.evoClientFlags, 0x03)
        self.assertEqual(
            written,
            [
                b"\x02"
                + numbers.x.to_bytes(32, "little")
                + numbers.y.to_bytes(32, "little")
                + b"\x0d\x03",
            ],
        )
        self.assertEqual(client._connectionState, ConnectionState.KEY_EXCHANGED)

    async def test_network_key_exchange_can_fallback_to_filtered_trailer(
        self,
    ) -> None:
        """allInvocations=False and env override both restore byte 66 = 0x01."""
        client, written, numbers = await self._run_key_exchange(all_invocations=False)
        expected_filtered = (
            b"\x02"
            + numbers.x.to_bytes(32, "little")
            + numbers.y.to_bytes(32, "little")
            + b"\x0d\x01"
        )
        self.assertEqual(client.evoClientFlags, 0x01)
        self.assertEqual(written, [expected_filtered])

        with patch.dict(os.environ, {"CASAMBI_BT_EVO_ALL_INVOCATIONS": "0"}):
            env_client, env_written, _ = await self._run_key_exchange()
            self.assertEqual(env_client.evoClientFlags, 0x01)
            self.assertEqual(env_written, [expected_filtered])

            # Explicit argument overrides environment variable.
            explicit_client, explicit_written, _ = await self._run_key_exchange(
                all_invocations=True
            )
            self.assertEqual(explicit_client.evoClientFlags, 0x03)
            self.assertEqual(explicit_written[0][-2:], b"\x0d\x03")

    async def test_exchangeKey_short_nodeinfo_raises_protocol_error(self) -> None:
        def cb(_: IncommingPacketType, __: dict) -> None:
            return

        c = CasambiClient("00:00:00:00:00:00", cb, lambda: None, _DummyNetwork())
        c._connectionState = ConnectionState.CONNECTED
        c._gattClient = _StubGattClient(b"\x01\x0b")  # NodeInfo prefix but too short

        with self.assertRaises(ProtocolError):
            await c.exchangeKey()

    async def test_exchangeKey_disconnect_while_waiting_for_notify_raises(self) -> None:
        def cb(_: IncommingPacketType, __: dict) -> None:
            return

        c = CasambiClient("00:00:00:00:00:00", cb, lambda: None, _DummyNetwork())
        c._connectionState = ConnectionState.CONNECTED
        c._gattClient = _DisconnectingGattClient(c)

        with self.assertRaises(ProtocolError):
            await c.exchangeKey()
