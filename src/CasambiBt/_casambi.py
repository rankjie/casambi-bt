import asyncio
import logging
from binascii import b2a_hex as b2a
from collections.abc import Callable, Mapping
from itertools import pairwise
from pathlib import Path
from typing import Any, cast

from bleak.backends.device import BLEDevice
from httpx import AsyncClient, RequestError, Timeout

from ._backup import createBackup, restoreBackup
from ._cache import Cache
from ._client import CasambiClient, ConnectionState, IncommingPacketType, ProtocolMode
from ._dongle_client import CasambiDongleClient
from ._network import SESSION_CACHE_FILE, Network
from ._network_events import NetworkEventDecoder
from ._operation import OpCode, OperationsContext
from ._unit import Group, Scene, Unit, UnitControlType, UnitState
from .errors import CloudUnavailableError, ConnectionStateError, ProtocolError


class Casambi:
    """Class to manage one Casambi network.

    This is the central point of interaction and should be preferred to dealing with the internal components,
    e.g. ``Network`` or ``CasambiClient``, directly.
    """

    def __init__(
        self,
        httpClient: AsyncClient | None = None,
        cachePath: Path | None = None,
    ) -> None:
        self._casaClient: CasambiClient | CasambiDongleClient | None = None
        self._casaNetwork: Network | None = None

        self._unitChangedCallbacks: list[Callable[[Unit], None]] = []
        self._switchEventCallbacks: list[Callable[[dict[str, Any]], None]] = []
        self._networkEventCallbacks: list[Callable[[dict[str, Any]], None]] = []
        self._receiveDiagnosticCallbacks: list[Callable[[dict[str, Any]], None]] = []
        self._networkEventDecoder = NetworkEventDecoder()
        self._disconnectCallbacks: list[Callable[[], None]] = []

        self._logger = logging.getLogger(__name__)
        self._opContext = OperationsContext()
        self._ownHttpClient = httpClient is None
        self._httpClient = httpClient
        self._connectLock = asyncio.Lock()

        self._cache = Cache(cachePath)

    def _checkNetwork(self) -> None:
        if not self._casaNetwork or not self._casaNetwork._networkRevision:
            raise ConnectionStateError(
                ConnectionState.AUTHENTICATED,
                ConnectionState.NONE,
                "Network information missing.",
            )

    @property
    def networkName(self) -> str:
        self._checkNetwork()
        return self._casaNetwork._networkName  # type: ignore

    @property
    def networkId(self) -> str:
        self._checkNetwork()
        return self._casaNetwork._id  # type: ignore

    @property
    def units(self) -> list[Unit]:
        """Get the units in the network if connected.

        :return: A list of all units in the network.
        :raises ConnectionStateError: There is no connection to the network.
        """
        self._checkNetwork()
        return self._casaNetwork.units  # type: ignore

    @property
    def groups(self) -> list[Group]:
        """Get the groups in the network if connected.

        :return: A list of all groups in the network.
        :raises ConnectionStateError: There is no connection to the network.
        """
        self._checkNetwork()
        return self._casaNetwork.groups  # type: ignore

    @property
    def scenes(self) -> list[Scene]:
        """Get the scenes of the network if connected.

        :return: A list of all scenes in the network.
        :raises ConnectionStateError: There is no connection to the network.
        """
        self._checkNetwork()
        return self._casaNetwork.scenes  # type: ignore

    @property
    def connected(self) -> bool:
        """Check whether there is an active connection to the network."""
        client = self._casaClient
        if client is None:
            return False
        if client._connectionState != ConnectionState.AUTHENTICATED:
            return False
        if isinstance(client, CasambiClient | CasambiDongleClient):
            return client.is_link_alive
        return True  # type: ignore[unreachable]

    @property
    def rawNetworkData(self) -> dict | None:
        """Get the raw network configuration data if available.
        
        :return: The raw network JSON data or None if not connected.
        """
        if self._casaNetwork:
            return self._casaNetwork.rawNetworkData
        return None

    @property
    def connectionInfo(self) -> dict[str, Any] | None:
        """Return observed connection metadata, without authentication material."""
        if not self.connected:
            return None
        client = cast(CasambiClient | CasambiDongleClient, self._casaClient)
        mode = client.protocolMode
        assert mode is not None, "Authenticated client has no protocol mode"
        return {
            "address": client.address,
            "gateway_unit": getattr(client, "_unit", None),
            "device_protocol": getattr(client, "_deviceProtocolVersion", None),
            "protocol_mode": mode.name.lower(),
        }

    async def connect(
        self,
        addr_or_device: str | BLEDevice,
        password: str,
        forceOffline: bool = False,
        *,
        networkAddress: str | None = None,
        preferCache: bool = False,
        allInvocations: bool | None = None,
        donglePort: str | None = None,
        dongleUnitId: int | None = None,
        dongleTxEnabled: bool = True,
        dongleListenBleAdv: bool = False,
    ) -> None:
        """Connect and authenticate to a network.

        :param addr: The MAC address of the network or a BLEDevice. Use `discover` to find the address of a network.
        :param password: The password for the network.
        :param forceOffline: Whether to avoid contacting the casambi servers.
        :param networkAddress: Original network address used for cloud access and
            cached keys when addr_or_device selects a different GATT node.
        :param preferCache: Use the cached network configuration without
            contacting the casambi servers if one exists. Use `refreshNetwork`
            to check for a newer configuration afterwards.
        :param allInvocations: On EVO networks, set client flag bit 1 (byte 66 = 0x03)
            during key exchange so the gateway streams all mesh invocations over GATT
            Type 7 instead of filtering to switch/trace opcodes. Defaults to True
            (or ``CASAMBI_BT_EVO_ALL_INVOCATIONS`` env var when ``None``).
        :param donglePort: Optional serial device path (e.g. ``/dev/serial/by-id/...``)
            for a flashed nRF52840 Casambi RF Mesh USB Dongle. When set, connects
            directly to the Casambi Evolution RF mesh without Bluetooth GATT.
        :param dongleUnitId: Virtual mesh unit ID (1..250) used by the dongle when
            transmitting commands. ``None`` selects an unused ID automatically.
        :param dongleTxEnabled: Allow active RF mesh TX control through the dongle
            (set ``False`` for passive RF sniffer mode).
        :param dongleListenBleAdv: Also listen on BLE advertising channels 37/38/39
            in the dongle's RF hopping cycle.
        :raises AuthenticationError: The supplied password is invalid.
        :raises ProtocolError: The network did not follow the expected protocol.
        :raises NetworkNotFoundError: No network was found under the supplied address.
        :raises NetworkOnlineUpdateNeededError: An offline update isn't possible in the current state.
        :raises BluetoothError: An error occurred in the bluetooth stack.
        """

        if isinstance(addr_or_device, BLEDevice):
            addr = addr_or_device.address
        else:
            # Add colons if necessary.
            if ":" not in addr_or_device:
                addr_or_device = ":".join(
                    ["".join(p) for p in pairwise(addr_or_device)][::2]
                )
            addr = addr_or_device

        self._logger.info(f"Trying to connect to casambi network {addr}...")

        network = await self._loadNetwork(
            networkAddress if networkAddress is not None else addr,
            password,
            forceOffline=forceOffline,
            preferCache=preferCache,
        )

        # Release any previous BLE or dongle client before opening a new one.
        if self._casaClient is not None:
            await self.disconnectClient()

        self._casaNetwork = network
        if donglePort:
            self._casaClient = CasambiDongleClient(
                donglePort,
                self._dataCallback,
                self._disconnectCallback,
                self._casaNetwork,
                invocationCallback=self._invocationCallback,
                receiveDiagnosticCallback=self._receiveDiagnosticCallback,
                unitId=dongleUnitId,
                txEnabled=dongleTxEnabled,
                listenBleAdv=dongleListenBleAdv,
            )
        else:
            self._casaClient = CasambiClient(
                addr_or_device,
                self._dataCallback,
                self._disconnectCallback,
                self._casaNetwork,
                invocationCallback=self._invocationCallback,
                receiveDiagnosticCallback=self._receiveDiagnosticCallback,
                allInvocations=allInvocations,
            )
        await self._connectClient()

    async def _loadNetwork(
        self,
        address: str,
        password: str,
        *,
        forceOffline: bool = False,
        preferCache: bool = False,
    ) -> Network:
        """Load and authenticate network metadata/keys without opening a radio transport."""
        if not self._httpClient:
            self._httpClient = AsyncClient(timeout=Timeout(15.0, connect=10.0))

        # Retrieve network information into a local Network first so a failed
        # connect never destroys a previously loaded network snapshot.
        uuid = address.replace(":", "").lower()
        await self._cache.setUuid(uuid)
        network = Network(uuid, self._httpClient, self._cache)
        await network.load()
        if preferCache and not forceOffline and await network.hasCache():
            self._logger.info("Using the cached network configuration.")
            forceOffline = True
        try:
            await network.logIn(password, forceOffline)
        except (CloudUnavailableError, RequestError) as err:
            self._logger.warning(
                "Casambi cloud can't be used (%s). Trying to continue offline.", err
            )
            forceOffline = True

        await network.update(forceOffline)
        return network

    async def fetchNetwork(
        self,
        address: str,
        password: str,
        forceOffline: bool = False,
        *,
        preferCache: bool = False,
    ) -> None:
        """Fetch and cache network configuration without opening a Bluetooth or RF link."""
        self._casaNetwork = await self._loadNetwork(
            address,
            password,
            forceOffline=forceOffline,
            preferCache=preferCache,
        )

    async def refreshNetwork(self, password: str) -> bool:
        """Check the cloud for a newer network configuration.

        A newer configuration is stored in the cache and used by the next
        connect; the units, groups and scenes in use are not changed.

        :param password: The password for the network.
        :return: True if a newer configuration was downloaded.
        :raises AuthenticationError: The cloud rejected the password or session.
        :raises CloudUnavailableError: The cloud can't be used at the moment.
        :raises ConnectionStateError: There is no network loaded.
        """
        self._checkNetwork()
        network = cast(Network, self._casaNetwork)
        await network.logIn(password)
        return await network.fetchUpdate()

    @property
    def networkRevision(self) -> int:
        """Revision of the network configuration in use."""
        self._checkNetwork()
        return cast(int, self._casaNetwork.revision)  # type: ignore[union-attr]

    async def exportOfflineBackup(self) -> dict[str, Any]:
        """Export everything needed to use the network without the cloud.

        The backup is JSON serializable and contains the network configuration
        including the keys of the network. Treat it like a password.

        :raises ConnectionStateError: There is no network loaded.
        :raises OfflineBackupError: The configuration or a unit type isn't cached.
        """
        self._checkNetwork()
        return await createBackup(cast(Network, self._casaNetwork))

    async def importOfflineBackup(self, backup: Mapping[str, Any]) -> str:
        """Restore an offline backup into the cache.

        A following connect with `preferCache` or `forceOffline` uses the
        restored configuration and doesn't need the cloud.

        :param backup: A backup created by `exportOfflineBackup`.
        :return: The bluetooth address of the network in the backup.
        :raises OfflineBackupError: The backup is invalid.
        """
        return await restoreBackup(self._cache, backup)

    async def _connectClient(self) -> None:
        """Initiate the Bluetooth or RF Mesh Dongle connection."""
        self._networkEventDecoder.reset()
        client = cast(CasambiClient | CasambiDongleClient, self._casaClient)
        await client.connect()
        try:
            if client.protocolMode == ProtocolMode.EVO:
                # EVO requires key exchange + authenticate.
                await client.exchangeKey()  # type: ignore[union-attr]
                await client.authenticate()  # type: ignore[union-attr]
            elif client.protocolMode == ProtocolMode.CLASSIC:
                # Classic needs an init write to trigger state broadcasts.
                # In EVO the key exchange/auth handshake implicitly signals the
                # device; Classic has no such handshake so we send a time-sync.
                await client.classicSendInit()  # type: ignore[union-attr]
            elif client.protocolMode == ProtocolMode.MESH_DONGLE:
                # CasambiDongleClient.connect() already verified PING/PONG and
                # configured the RF radio with the network's UUID and mesh key.
                pass
        except BaseException:
            try:
                await asyncio.shield(client.disconnect())
            except Exception:
                self._logger.debug(
                    "Failed to clean up client after handshake error.", exc_info=True
                )
            raise
        info = self.connectionInfo
        if info is not None:
            self._receiveDiagnosticCallback({"stage": "connection", **info})

    async def setUnitState(self, target: Unit, state: UnitState) -> None:
        """Set the state of one unit directly.

        :param target: The targeted unit.
        :param state: The desired state.
        :return: Nothing is returned by this function. To get the new state register a change handler.
        """
        stateBytes = target.getStateAsBytes(state)
        await self._send(target, stateBytes, OpCode.SetState)

    async def setLevel(self, target: Unit | Group | None, level: int) -> None:
        """Set the level (brightness) for one or multiple units.

        If ``target`` is of type ``Unit`` only this unit is affected.
        If ``target`` is of type ``Group`` the whole group is affected.
        if ``target`` is of type ``None`` all units in the network are affected.

        :param target: One or multiple targeted units.
        :param level: The desired level in range [0, 255]. If 0 the unit is turned off.
        :return: Nothing is returned by this function. To get the new state register a change handler.
        :raises ValueError: The supplied level isn't in range
        """
        if level < 0 or level > 255:
            raise ValueError()

        payload = level.to_bytes(1, byteorder="big", signed=False)

        # Classic protocol uses signed command frames (u1.C1753e / u1.EnumC1754f).
        if self._casaClient is not None and self._casaClient.protocolMode == ProtocolMode.CLASSIC:
            # Check if we should use the alternative simple format from BLE captures
            import os
            use_simple = os.environ.get("CASAMBI_BT_CLASSIC_FORMAT", "").lower() == "simple"

            if use_simple:
                # Simple format: [counter][unit_id][param_len][dimmer]
                # For "all units", use unit_id=0xFF
                if isinstance(target, Unit):
                    cmd = self._casaClient.buildClassicCommandSimple(target.deviceId, level)
                elif isinstance(target, Group):
                    # Groups in simple format: not fully confirmed, try group ID
                    cmd = self._casaClient.buildClassicCommandSimple(target.groudId, level)
                elif target is None:
                    cmd = self._casaClient.buildClassicCommandSimple(0xFF, level)
                else:
                    raise TypeError(f"Unkown target type {type(target)}")
            else:
                # EnumC1754f ordinals (ground truth: casambi-android u1.EnumC1754f):
                # - AllUnitsLevel=4, UnitLevel=7, GroupLevel=26
                if isinstance(target, Unit):
                    cmd = self._casaClient.buildClassicCommand(7, payload, target_id=target.deviceId)
                elif isinstance(target, Group):
                    cmd = self._casaClient.buildClassicCommand(26, payload, target_id=target.groudId)
                elif target is None:
                    cmd = self._casaClient.buildClassicCommand(4, payload)
                else:
                    raise TypeError(f"Unkown target type {type(target)}")

            await self._sendClientPacket(cmd)
            return

        await self._send(target, payload, OpCode.SetLevel)

    async def setVertical(self, target: Unit | Group | None, vertical: int) -> None:
        """Set the vertical (balance between top and bottom LED) for one or multiple units.

        If ``target`` is of type ``Unit`` only this unit is affected.
        If ``target`` is of type ``Group`` the whole group is affected.
        if ``target`` is of type ``None`` all units in the network are affected.

        :param target: One or multiple targeted units.
        :param vertical: The desired vertical balance in range [0, 255]. If 0 the unit is turned off.
        :return: Nothing is returned by this function. To get the new state register a change handler.
        :raises ValueError: The supplied level isn't in range
        """
        if vertical < 0 or vertical > 255:
            raise ValueError()

        payload = vertical.to_bytes(1, byteorder="big", signed=False)

        if self._casaClient is not None and self._casaClient.protocolMode == ProtocolMode.CLASSIC:
            # EnumC1754f ordinals: AllUnitsVertical=22, UnitVertical=24, GroupVertical=29
            if isinstance(target, Unit):
                cmd = self._casaClient.buildClassicCommand(24, payload, target_id=target.deviceId)
            elif isinstance(target, Group):
                cmd = self._casaClient.buildClassicCommand(29, payload, target_id=target.groudId)
            elif target is None:
                cmd = self._casaClient.buildClassicCommand(22, payload)
            else:
                raise TypeError(f"Unkown target type {type(target)}")

            await self._sendClientPacket(cmd)
            return

        await self._send(target, payload, OpCode.SetVertical)

    async def setSlider(self, target: Unit | Group | None, value: int) -> None:
        """Set the slider for one or multiple units.

        If ``target`` is of type ``Unit`` only this unit is affected.
        If ``target`` is of type ``Group`` the whole group is affected.
        if ``target`` is of type ``None`` all units in the network are affected.

        :param target: One or multiple targeted units.
        :param value: The desired value in range [0, 255].
        :return: Nothing is returned by this function. To get the new state register a change handler.
        :raises ValueError: The supplied level isn't in range
        """
        if value < 0 or value > 255:
            raise ValueError()

        payload = value.to_bytes(1, byteorder="big", signed=False)
        await self._send(target, payload, OpCode.SetSlider)

    async def setWhite(self, target: Unit | Group | None, level: int) -> None:
        """Set the white level for one or multiple units.

        If ``target`` is of type ``Unit`` only this unit is affected.
        If ``target`` is of type ``Group`` the whole group is affected.
        if ``target`` is of type ``None`` all units in the network are affected.

        :param target: One or multiple targeted units.
        :param level: The desired level in range [0, 255].
        :return: Nothing is returned by this function. To get the new state register a change handler.
        :raises ValueError: The supplied level isn't in range
        """
        if level < 0 or level > 255:
            raise ValueError()

        payload = level.to_bytes(1, byteorder="big", signed=False)

        if self._casaClient is not None and self._casaClient.protocolMode == ProtocolMode.CLASSIC:
            # EnumC1754f ordinals: AllUnitsWhite=23, UnitWhite=25, GroupWhite=30
            if isinstance(target, Unit):
                cmd = self._casaClient.buildClassicCommand(25, payload, target_id=target.deviceId)
            elif isinstance(target, Group):
                cmd = self._casaClient.buildClassicCommand(30, payload, target_id=target.groudId)
            elif target is None:
                cmd = self._casaClient.buildClassicCommand(23, payload)
            else:
                raise TypeError(f"Unkown target type {type(target)}")

            await self._sendClientPacket(cmd)
            return

        await self._send(target, payload, OpCode.SetWhite)

    async def setColor(
        self, target: Unit | Group | None, rgbColor: tuple[int, int, int]
    ) -> None:
        """Set the rgb color for one or multiple units.

        If ``target`` is of type ``Unit`` only this unit is affected.
        If ``target`` is of type ``Group`` the whole group is affected.
        if ``target`` is of type ``None`` all units in the network are affected.

        :param target: One or multiple targeted units.
        :param rgbColor: The desired color as a tuple of three ints in range [0, 255].
        :return: Nothing is returned by this function. To get the new state register a change handler.
        :raises ValueError: The supplied rgbColor isn't in range
        """

        if self._casaClient is not None and self._casaClient.protocolMode == ProtocolMode.CLASSIC:
            # Classic uses RGB payload (3 bytes) directly.
            r, g, b = rgbColor
            if not (0 <= r <= 255 and 0 <= g <= 255 and 0 <= b <= 255):
                raise ValueError("rgbColor out of range.")
            payload = bytes([r & 0xFF, g & 0xFF, b & 0xFF])

            # EnumC1754f ordinals: AllUnitsColor=6, UnitColor=9, GroupColor=28
            if isinstance(target, Unit):
                cmd = self._casaClient.buildClassicCommand(9, payload, target_id=target.deviceId)
            elif isinstance(target, Group):
                cmd = self._casaClient.buildClassicCommand(28, payload, target_id=target.groudId)
            elif target is None:
                cmd = self._casaClient.buildClassicCommand(6, payload)
            else:
                raise TypeError(f"Unkown target type {type(target)}")

            await self._sendClientPacket(cmd)
            return

        # Evolution uses HS payload (hue 10-bit + sat 8-bit) for SetColor.
        state = UnitState()
        state.rgb = rgbColor
        hs: tuple[float, float] = state.hs  # type: ignore[assignment]
        hue = round(hs[0] * 1023)
        sat = round(hs[1] * 255)

        payload = hue.to_bytes(2, byteorder="little", signed=False) + sat.to_bytes(
            1, byteorder="little", signed=False
        )
        await self._send(target, payload, OpCode.SetColor)

    async def setTemperature(
        self, target: Unit | Group | None, temperature: int
    ) -> None:
        """Set the temperature for one or multiple units.

        If ``target`` is of type ``Unit`` only this unit is affected.
        If ``target`` is of type ``Group`` the whole group is affected.
        if ``target`` is of type ``None`` all units in the network are affected.

        :param target: One or multiple targeted units.
        :param temperature: The desired temperature in degrees Kelvin.
        :return: Nothing is returned by this function. To get the new state register a change handler.
        :raises ValueError: The supplied temperature isn't in range
        """

        temperature = int(temperature / 50)
        payload = temperature.to_bytes(1, byteorder="big", signed=False)

        if self._casaClient is not None and self._casaClient.protocolMode == ProtocolMode.CLASSIC:
            # EnumC1754f ordinals: AllUnitsTemperature=5, UnitTemperature=8, GroupTemperature=27
            if isinstance(target, Unit):
                cmd = self._casaClient.buildClassicCommand(8, payload, target_id=target.deviceId)
            elif isinstance(target, Group):
                cmd = self._casaClient.buildClassicCommand(27, payload, target_id=target.groudId)
            elif target is None:
                cmd = self._casaClient.buildClassicCommand(5, payload)
            else:
                raise TypeError(f"Unkown target type {type(target)}")

            await self._sendClientPacket(cmd)
            return

        await self._send(target, payload, OpCode.SetTemperature)

    async def setColorXY(
        self, target: Unit | Group | None, xyColor: tuple[float, float]
    ) -> None:
        """Set the xy color for one or multiple units.

        If ``target`` is of type ``Unit`` only this unit is affected.
        If ``target`` is of type ``Group`` the whole group is affected.
        if ``target`` is of type ``None`` all units in the network are affected.

        :param target: One or multiple targeted units.
        :param xyColor: The desired color as a pair of floats in the range [0.0, 1.0].
        :return: Nothing is returned by this function. To get the new state register a change handler.
        :raises ValueError: The supplied XYColor isn't in range or not supported by the supplied unit.
        """

        if self._casaClient is not None and self._casaClient.protocolMode == ProtocolMode.CLASSIC:
            # Classic command set (u1.EnumC1754f) only exposes RGB color control.
            raise ValueError("XY color control is not supported on Classic networks.")

        if xyColor[0] < 0.0 or xyColor[0] > 1.0 or xyColor[1] < 0.0 or xyColor[1] > 1.0:
            raise ValueError("Color out of range.")

        # We assume a default length of 22 bits, so 11 bits per coordinate. Is this sane?
        coordLen = 11
        if target is not None and isinstance(target, Unit):
            control = target.unitType.get_control(UnitControlType.XY)
            if control is None:
                raise ValueError("The control isn't supported by this unit.")
            coordLen = control.length // 2
        mask = (1 << coordLen) - 1
        x = round(xyColor[0] * mask) & mask
        y = round(xyColor[1] * mask) & mask

        payload = ((x << coordLen) | y).to_bytes(3, byteorder="little", signed=False)
        await self._send(target, payload, OpCode.SetColorXY)

    async def turnOn(self, target: Unit | Group | None) -> None:
        """Turn one or multiple units on to their last level.

        If ``target`` is of type ``Unit`` only this unit is affected.
        If ``target`` is of type ``Group`` the whole group is affected.
        if ``target`` is of type ``None`` all units in the network are affected.

        :param target: One or multiple targeted units.
        :return: Nothing is returned by this function. To get the new state register a change handler.
        """

        if self._casaClient is not None and self._casaClient.protocolMode == ProtocolMode.CLASSIC:
            # Classic uses a longer payload for "restore last level" (ground truth: casambi-android u1.C1751c.o()).
            payload = bytes([0xFF, 0x01, 0x00, 0x00, 0x01])
            # EnumC1754f ordinals: AllUnitsLevel=4, UnitLevel=7, GroupLevel=26
            if isinstance(target, Unit):
                cmd = self._casaClient.buildClassicCommand(7, payload, target_id=target.deviceId)
            elif isinstance(target, Group):
                cmd = self._casaClient.buildClassicCommand(26, payload, target_id=target.groudId)
            elif target is None:
                cmd = self._casaClient.buildClassicCommand(4, payload)
            else:
                raise TypeError(f"Unkown target type {type(target)}")

            await self._sendClientPacket(cmd)
            return

        # Use -1 to indicate special packet format
        # Use RestoreLastLevel flag (1) and UseFullTimeFlag (4).
        # Not sure what UseFullTime does but this is what the app uses.
        await self._send(target, b"\xff\x05", OpCode.SetLevel)

    async def switchToScene(self, target: Scene, level: int = 0xFF) -> None:
        """Switch the network to a predefined scene.

        :param target: The scene to switch to.
        :param level: An optional relative brightness for all units in the scene.
        :return: Nothing is returned by this function. To get the new state register a change handler.
        """
        if level < 0 or level > 255:
            raise ValueError()

        if self._casaClient is None:
            raise ConnectionStateError(
                ConnectionState.AUTHENTICATED,
                ConnectionState.NONE,
            )

        # Classic scenes use a dedicated command type (CommandTypeSceneLevel = ordinal 1).
        # Ground truth: casambi-android `u1.C1751c.u(float, P1)` builds payload [level,0,0,1]
        # and targets the scene id.
        if self._casaClient.protocolMode == ProtocolMode.CLASSIC:
            payload = bytes([level, 0x00, 0x00, 0x01])
            cmd = self._casaClient.buildClassicCommand(
                1,
                payload,
                target_id=target.sceneId,
            )
            await self._sendClientPacket(cmd)
            return

        # EVO/INVOCATION: use SetLevel with a scene target selector.
        await self._send(target, level.to_bytes(1, byteorder="big", signed=False), OpCode.SetLevel)

    async def _send(
        self, target: Unit | Group | Scene | None, state: bytes, opcode: OpCode
    ) -> None:
        if self._casaClient is None:
            raise ConnectionStateError(
                ConnectionState.AUTHENTICATED,
                ConnectionState.NONE,
            )
        if self._casaClient.protocolMode == ProtocolMode.CLASSIC:
            # Classic uses a completely different command encoding (u1.C1753e/u1.EnumC1754f).
            # Public APIs that support Classic handle it explicitly; anything reaching here would
            # send an EVO INVOCATION packet which is not valid on Classic.
            raise ProtocolError(f"Operation {opcode.name} is not supported on Classic networks via INVOCATION.")

        targetCode = 0
        if isinstance(target, Unit):
            assert target.deviceId <= 0xFF
            targetCode = (target.deviceId << 8) | 0x01
        elif isinstance(target, Group):
            assert target.groudId <= 0xFF
            targetCode = (target.groudId << 8) | 0x02
        elif isinstance(target, Scene):
            assert target.sceneId <= 0xFF
            targetCode = (target.sceneId << 8) | 0x04
        elif target is not None:
            raise TypeError(f"Unkown target type {type(target)}")

        self._logger.debug(
            f"Sending operation {opcode.name} with payload {b2a(state)} for {targetCode:x}"
        )

        opPkt = self._opContext.prepareOperation(opcode, targetCode, state)
        await self._sendClientPacket(opPkt)

    async def _sendClientPacket(self, pkt: bytes) -> None:
        if self._casaClient is None:
            raise ConnectionStateError(
                ConnectionState.AUTHENTICATED,
                ConnectionState.NONE,
            )
        try:
            await self._casaClient.send(pkt)
        except ConnectionStateError as exc:
            if exc.got == ConnectionState.NONE:
                async with self._connectLock:
                    if not self.connected:
                        self._logger.info("Trying to reconnect broken connection once.")
                        await self._connectClient()
                await self._casaClient.send(pkt)
            else:
                raise exc

    def _dataCallback(
        self, packetType: IncommingPacketType, data: dict[str, Any]
    ) -> None:
        self._logger.debug("Incomming data callback of type %s", packetType)
        if packetType == IncommingPacketType.UnitState:
            self._logger.debug(
                f"Handling changed state {b2a(data['state'])} for unit {data['id']}"
            )

            found = False
            units = self._casaNetwork.units if self._casaNetwork is not None else []
            for u in units:
                if u.deviceId == data["id"]:
                    found = True
                    # Classic unit state records may be partial; Unit.setStateFromBytes()
                    # merges partial buffers into the last known full state.
                    u.setStateFromBytes(data["state"])
                    u._on = data["on"]
                    u._online = data["online"]

                    if self._networkEventCallbacks:
                        try:
                            events = self._networkEventDecoder.decode(u, data["state"])
                        except Exception:
                            self._logger.error(
                                "Exception decoding network events for unit %s; continuing live state dispatch.",
                                u.deviceId,
                                exc_info=True,
                            )
                        else:
                            self._emitNetworkEvents(events)

                    # Notify listeners
                    for h in tuple(self._unitChangedCallbacks):
                        try:
                            h(u)
                        except Exception:
                            self._logger.error(
                                f"Exception occurred in unitChangedCallback {h}.",
                                exc_info=True,
                            )

            if not found:
                self._logger.error(
                    f"Changed state notification for unkown unit {data['id']}"
                )
        elif packetType == IncommingPacketType.SwitchEvent:
            self._logger.debug(
                f"Handling switch event: unit_id={data.get('unit_id')}, "
                f"button={data.get('button')}, event={data.get('event')}"
            )

            # Notify listeners
            for switch_handler in tuple(self._switchEventCallbacks):
                try:
                    switch_handler(data)
                except Exception:
                    self._logger.error(
                        f"Exception occurred in switchEventCallback {switch_handler}.",
                        exc_info=True,
                    )
        else:
            self._logger.warning(f"Handler for type {packetType} not implemented!")

    def registerUnitChangedHandler(self, handler: Callable[[Unit], None]) -> None:
        """Register a new handler for unit state changed.

        This handler is called whenever a new state for a unit is received.
        The handler is supplied by the unit for which the state changed
        and the state property of the unit is set to the new state.

        :param handler: The method to call when a new unit state is received.
        """
        self._unitChangedCallbacks.append(handler)
        self._logger.debug(f"Registered unit changed handler {handler}")

    def _invocationCallback(
        self, data: bytes, packet_seq: int | None, arrival_sequence: int
    ) -> None:
        if self._networkEventCallbacks:
            has_network = (
                self._casaNetwork is not None and bool(self._casaNetwork._networkRevision)
            )
            names = (
                {unit.deviceId: unit.name for unit in getattr(self._casaNetwork, "units", ())}
                if has_network
                else {}
            )
            group_names = (
                {
                    group.groudId: group.name
                    for group in getattr(self._casaNetwork, "groups", ())
                }
                if has_network
                else {}
            )
            scene_names = (
                {
                    scene.sceneId: scene.name
                    for scene in getattr(self._casaNetwork, "scenes", ())
                }
                if has_network
                else {}
            )
            self._emitNetworkEvents(
                self._networkEventDecoder.decode_invocations(
                    data,
                    names=names,
                    group_names=group_names,
                    scene_names=scene_names,
                    packet_sequence=packet_seq,
                    arrival_sequence=arrival_sequence,
                )
            )

    def _emitNetworkEvents(self, events: list[dict[str, Any]]) -> None:
        rf_meta = getattr(self._casaClient, "currentRxMetadata", None)
        for event in events:
            payload = {**event, **rf_meta} if rf_meta else dict(event)
            for handler in tuple(self._networkEventCallbacks):
                try:
                    handler(dict(payload))
                except Exception:
                    # A consumer failure must not stop delivery to other consumers.
                    self._logger.exception("Exception in network event handler %r", handler)

    def registerNetworkEventHandler(self, handler: Callable[[dict[str, Any]], None]) -> None:
        """Receive profile state changes and decoded input events for this network.

        Rows contain the official page's time, timestamp, unit, name, type and value
        fields, plus source and decoding details. Register before connecting to
        receive the initial snapshot. State copies are suppressed per control;
        type 7 rows expose received frames before the legacy switch decoder's
        inferred cross-source merging. Unknown invocation payloads remain opaque.
        """
        self._networkEventCallbacks.append(handler)

    def unregisterNetworkEventHandler(self, handler: Callable[[dict[str, Any]], None]) -> None:
        """Remove a network event handler; raise ValueError if it was not registered."""
        self._networkEventCallbacks.remove(handler)

    def _receiveDiagnosticCallback(self, diagnostic: dict[str, Any]) -> None:
        for handler in tuple(self._receiveDiagnosticCallbacks):
            try:
                handler(dict(diagnostic))
            except Exception as error:
                # Diagnostics are an independent consumer, never the BLE control path.
                self._logger.error(
                    "Receive diagnostic consumer failed (%s)", type(error).__name__
                )

    def registerReceiveDiagnosticHandler(
        self, handler: Callable[[dict[str, Any]], None]
    ) -> None:
        """Receive packet/decoder metadata and authenticated connection information."""
        self._receiveDiagnosticCallbacks.append(handler)

    def unregisterReceiveDiagnosticHandler(
        self, handler: Callable[[dict[str, Any]], None]
    ) -> None:
        """Remove a receive metadata consumer; raise ValueError if unregistered."""
        self._receiveDiagnosticCallbacks.remove(handler)

    def unregisterUnitChangedHandler(self, handler: Callable[[Unit], None]) -> None:
        """Unregister an existing unit state change handler.

        :param handler: The handler to unregister.
        :raises ValueError: If the handler isn't registered.
        """
        self._unitChangedCallbacks.remove(handler)
        self._logger.debug(f"Removed unit changed handler {handler}")

    def registerSwitchEventHandler(
        self, handler: Callable[[dict[str, Any]], None]
    ) -> None:
        """Register a new handler for switch events.

        This handler is called whenever a switch event is received.
        The handler is supplied with a dictionary containing (at minimum):
        - unit_id: target unit id (from INVOCATION target high byte)
        - button: best-effort "label" (typically 1..4 for 4-gang switches)
        - event: "button_press" | "button_release" | "input_event"

        Switch events are parsed from decrypted packet type=7 (INVOCATION stream),
        matching casambi-android `v1.C1775b.Q(Q2.h)`. Extra diagnostic keys include:
        - invocation_flags, opcode, origin, target, target_type, age, origin_handle
        - button_event_index (0..7), param_p, param_s
        - input_index (0..7), input_code, input_b1, input_channel, input_value16, input_mapped_event
        - packet_sequence, arrival_sequence, raw_packet, decrypted_data, payload_hex, frame_offset, event_id

        :param handler: The method to call when a switch event is received.
        """
        self._switchEventCallbacks.append(handler)
        self._logger.debug(f"Registered switch event handler {handler}")

    def unregisterSwitchEventHandler(
        self, handler: Callable[[dict[str, Any]], None]
    ) -> None:
        """Unregister an existing switch event handler.

        :param handler: The handler to unregister.
        :raises ValueError: If the handler isn't registered.
        """
        self._switchEventCallbacks.remove(handler)
        self._logger.debug(f"Removed switch event handler {handler}")

    def registerDisconnectCallback(self, callback: Callable[[], None]) -> None:
        """Register a disconnect callback.

        The callback is called whenever the Bluetooth stack reports that
        the Bluetooth connection to the network was disconnected.

        :params callback: The callback to register.
        """
        self._disconnectCallbacks.append(callback)
        self._logger.debug(f"Registered disconnect callback {callback}")

    def unregisterDisconnectCallback(self, callback: Callable[[], None]) -> None:
        """Unregister an existing disconnect callback.

        :param callback: The callback to unregister.
        :raises ValueError: If the callback isn't registered.
        """
        self._disconnectCallbacks.remove(callback)
        self._logger.debug(f"Removed disconnect callback {callback}")

    async def invalidateCache(self, uuid: str) -> None:
        """Invalidates the cache for a network.

        :param uuid: The address of the network.
        """

        # We can't use our own cache here since the invalidation happens
        # before the first connection attempt.
        tempCache = Cache(self._cache._cachePath)
        await tempCache.setUuid(uuid)
        await tempCache.invalidateCache()

    async def clearSession(self, uuid: str) -> None:
        """Drop only the cached cloud session so the next online login verifies credentials.

        Preserves the cached network configuration, keys and unit types so a
        failed validation never destroys working offline data.
        """
        normalized = uuid.replace(":", "").lower()
        tempCache = Cache(self._cache._cachePath)
        await tempCache.setUuid(normalized)
        async with tempCache as cachePath:
            await (cachePath / SESSION_CACHE_FILE).unlink(missing_ok=True)

    def _disconnectCallback(self) -> None:
        # Mark all units as offline on disconnect.
        if self._casaNetwork is not None and self._casaNetwork._networkRevision:
            for u in self._casaNetwork.units:
                u._online = False
                for h in tuple(self._unitChangedCallbacks):
                    try:
                        h(u)
                    except Exception:
                        self._logger.error(
                            f"Exception occurred in unitChangedHandler {h}.",
                            exc_info=True,
                        )

        for d in tuple(self._disconnectCallbacks):
            try:
                d()
            except Exception:
                self._logger.error(
                    f"Exception occurred in disconnectCallback {d}.",
                    exc_info=True,
                )

    async def setParameter(self, unitId: int, parameterTag: int, parameterData: bytes) -> None:
        """Send a SetParameter command to a unit.
        
        Args:
            unitId: The ID of the unit to send the command to
            parameterTag: The parameter tag/ID to update
            parameterData: The raw parameter data to send
        """
        if not self._casaClient:
            raise RuntimeError("Not connected to network")
        
        # Build payload: [parameter_tag][parameter_data]
        # Note: SetParameter supports max 31 bytes after the tag.
        payload = bytes([parameterTag]) + parameterData[:31]
        
        # Send using OpCode.SetParameter (26)
        opPkt = self._opContext.prepareOperation(OpCode.SetParameter, (unitId << 8) | 0x01, payload)
        await self._casaClient.send(opPkt)

    async def send_ext_packet(self, unit_id: int, seq: int, chunk: bytes, *, lifetime: int = 9) -> None:
        """Send an extended packet (ExtPacketSend / opcode 43) to a unit.

        Payload is framed as: [0x29][seq][chunk...]

        Notes:
        - Total payload must be <= 63 bytes, so len(chunk) <= 61.
        - Lifetime defaults to 9 to mirror longer-running multi-chunk ops seen on Android.
        """
        if not self._casaClient:
            raise RuntimeError("Not connected to network")

        if seq < 0 or seq > 255:
            raise ValueError("seq must be 0..255")
        if len(chunk) > 61:
            raise ValueError("chunk too large; max 61 bytes to fit ExtPacket payload")

        payload = bytes([0x29, seq & 0xFF]) + chunk
        target = (int(unit_id) << 8) | 0x01
        opPkt = self._opContext.prepareOperation(
            OpCode.ExtPacketSend,
            target,
            payload,
            lifetime=lifetime,
        )
        await self._casaClient.send(opPkt)

    async def start_switch_session(self, unit_id: int, *, payload: bytes = b"", lifetime: int = 9) -> None:
        """Experimental: send AcquireSwitchSession (opcode 42).

        Payload is device-specific and currently unknown for switchConfig; by default
        sends an empty payload. Use for experimentation only until framing is confirmed.
        """
        if not self._casaClient:
            raise RuntimeError("Not connected to network")
        if len(payload) > 63:
            raise ValueError("payload too large; max 63 bytes")
        target = (int(unit_id) << 8) | 0x01
        opPkt = self._opContext.prepareOperation(
            OpCode.AcquireSwitchSession,
            target,
            payload,
            lifetime=lifetime,
        )
        await self._casaClient.send(opPkt)

    async def apply_switch_config_ble(self, unit_id: int, *, parameter_tag: int | None = None) -> None:
        """Attempt to push the unit's switchConfig to the device over BLE.

        This method currently supports only very small configurations that fit
        into a single SetParameter payload (max 31 bytes after the tag).

        Args:
            unit_id: The ID of the unit to update.
            parameter_tag: Optional override for the parameter tag; if not provided,
                           a default of 1 is used (subject to device variation).

        Raises:
            RuntimeError: If not connected or no raw network data.
            ValueError: If the encoded switchConfig is too large for SetParameter.
        """
        if not self._casaClient:
            raise RuntimeError("Not connected to network")
        if not self._casaNetwork or not self._casaNetwork.rawNetworkData:
            raise RuntimeError("No raw network data available; connect and update first")

        units = self._casaNetwork.rawNetworkData.get("network", {}).get("units", [])
        unit_data = next((u for u in units if u.get("deviceID") == unit_id), None)
        if not unit_data:
            raise ValueError(f"Unit {unit_id} not found in raw network data")

        switch_config = unit_data.get("switchConfig") or {}

        import json
        config_bytes = json.dumps(switch_config, separators=(",", ":")).encode("utf-8")

        # Protocol restriction: SetParameter accepts max 31 bytes after tag.
        if len(config_bytes) > 31:
            raise ValueError(
                "switchConfig exceeds 31 bytes; multi-packet BLE apply is required. "
                "This library will need an extended writer (AcquireSwitchSession/ExtPacketSend) to support large configs."
            )

        tag = 1 if parameter_tag is None else int(parameter_tag)
        await self.setParameter(unit_id, tag, config_bytes)
        self._logger.info(
            "Applied switchConfig via SetParameter (tag=%s, bytes=%s) for unit %s",
            tag,
            len(config_bytes),
            unit_id,
        )

    async def apply_switch_config_ble_large(self, unit_id: int) -> None:
        """Experimental: attempt to push switchConfig using ExtPacketSend in chunks.

        WARNING: Framing is not fully confirmed for switchConfig updates. This method
        sends raw JSON bytes chunked as consecutive ExtPacket frames with header
        [0x29][seq]. Use only for experimentation and logs; correctness is not guaranteed.
        """
        if not self._casaClient:
            raise RuntimeError("Not connected to network")
        if not self._casaNetwork or not self._casaNetwork.rawNetworkData:
            raise RuntimeError("No raw network data available; connect and update first")

        units = self._casaNetwork.rawNetworkData.get("network", {}).get("units", [])
        unit_data = next((u for u in units if u.get("deviceID") == unit_id), None)
        if not unit_data:
            raise ValueError(f"Unit {unit_id} not found in raw network data")

        switch_config = unit_data.get("switchConfig") or {}
        import json
        data = json.dumps(switch_config, separators=(",", ":")).encode("utf-8")

        # Attempt to start a switch session before sending chunks. Some devices
        # expect an AcquireSwitchSession (opcode 42) handshake prior to ExtPacketSend.
        try:
            await self.start_switch_session(unit_id)
            self._logger.info("Started switch session (AcquireSwitchSession) for unit %s", unit_id)
        except Exception as e:
            # Non-fatal: proceed without session if device doesn't require it.
            self._logger.info(
                "AcquireSwitchSession not acknowledged or unsupported for unit %s (%s); proceeding with ExtPacketSend only.",
                unit_id,
                e,
            )

        # Chunk into 61-byte pieces (ExtPacket payload allows 63 total minus 2-byte header)
        max_chunk = 61
        seq = 0
        for off in range(0, len(data), max_chunk):
            chunk = data[off : off + max_chunk]
            await self.send_ext_packet(unit_id, seq, chunk, lifetime=9)
            self._logger.debug(
                "ExtPacket chunk sent: unit=%s seq=%s size=%s/%s", unit_id, seq, len(chunk), len(data)
            )
            seq = (seq + 1) & 0xFF
        self._logger.info(
            "ExtPacket switchConfig attempt complete (unit=%s, total_bytes=%s, chunks=%s)",
            unit_id,
            len(data),
            (len(data) + max_chunk - 1) // max_chunk,
        )

    async def update_button_config(
        self,
        unit_id: int,
        button_index: int,
        action_type: str,
        target_id: int | None = None,
        *,
        exclusive_scenes: bool | None = None,
        long_press_all_off: bool | None = None,
        toggle_disabled: bool | None = None,
    ) -> dict:
        """Update one button entry in a unit's switchConfig in the cached network data.

        Android mapping for actions (EnumC0105q):
        - none -> 0, target 0
        - scene -> 1, target=sceneID
        - control_unit -> 2, target=deviceID
        - control_group -> 3, target=groupID
        - all_units -> 4, target=255
        - resume_automation -> 6, target=0
        - resume_automation_group -> 7, target=groupID

        Returns the updated switchConfig dict.
        """
        if button_index < 0 or button_index > 7:
            raise ValueError("button_index must be in range 0..7")

        raw = self.rawNetworkData
        if not raw:
            raise RuntimeError("No raw network data loaded. Connect and update first.")

        # Locate the unit's JSON entry
        units = raw.get("network", {}).get("units", [])
        unit_data = None
        for u in units:
            if u.get("deviceID") == unit_id:
                unit_data = u
                break
        if not unit_data:
            raise ValueError(f"Unit {unit_id} not found in raw network data")

        switch_config = unit_data.get("switchConfig") or {}
        buttons: list[dict] = switch_config.get("buttons") or []

        action_map = {
            "none": 0,
            "scene": 1,
            "control_unit": 2,
            "control_group": 3,
            "all_units": 4,
            "resume_automation": 6,
            "resume_automation_group": 7,
        }
        if action_type not in action_map:
            raise ValueError(
                "Unsupported action_type. Use one of: none, scene, control_unit, "
                "control_group, all_units, resume_automation, resume_automation_group"
            )
        action_code = action_map[action_type]

        if action_type == "all_units":
            resolved_target = 255
        elif action_type in ("none", "resume_automation"):
            resolved_target = 0
        else:
            if target_id is None:
                raise ValueError(f"target_id is required for action_type '{action_type}'")
            resolved_target = int(target_id)

        # Find or create entry for this button index
        existing = None
        for b in buttons:
            if b.get("type") == button_index:
                existing = b
                break
        entry = existing or {"type": button_index, "action": 0, "target": 0}
        entry["action"] = action_code
        entry["target"] = resolved_target
        if not existing:
            buttons.append(entry)

        # Persist and apply optional flags
        switch_config["buttons"] = buttons
        if exclusive_scenes is not None:
            switch_config["exclusiveScenes"] = bool(exclusive_scenes)
        if long_press_all_off is not None:
            switch_config["longPressAllOff"] = bool(long_press_all_off)
        if toggle_disabled is not None:
            switch_config["toggleDisabled"] = bool(toggle_disabled)

        unit_data["switchConfig"] = switch_config

        self._logger.info(
            "Updated switchConfig (unit=%s, button=%s, action=%s, target=%s)",
            unit_id,
            button_index,
            action_type,
            resolved_target,
        )

        return switch_config

    async def disconnectClient(self) -> None:
        """Disconnect only the Bluetooth client, keeping loaded network metadata intact."""
        client = self._casaClient
        self._casaClient = None
        if client is not None:
            try:
                await asyncio.shield(client.disconnect())
            except Exception:
                self._logger.error("Failed to disconnect from client.", exc_info=True)

    async def disconnect(self) -> None:
        """Disconnect from the network."""
        await self.disconnectClient()
        if self._casaNetwork:
            try:
                await asyncio.shield(self._casaNetwork.disconnect())
            except Exception:
                self._logger.error("Failed to disconnect from network.", exc_info=True)
            self._casaNetwork = None
        if self._ownHttpClient and self._httpClient is not None:
            http_client = self._httpClient
            self._httpClient = None
            try:
                await asyncio.shield(http_client.aclose())
            except Exception:
                self._logger.error("Failed to close http client.", exc_info=True)
