"""Top-level module for CasambiBt."""

# Import everything that should be public
# ruff: noqa: F401

from ._casambi import Casambi
from ._client import ProtocolMode
from ._discover import discover
from ._dongle_client import CasambiDongleClient, DongleInfo, discover_dongles
from ._network_events import NetworkEventDecoder, input_observation
from ._unit import (
    ColorSource,
    Group,
    Scene,
    Unit,
    UnitControl,
    UnitControlType,
    UnitState,
    UnitType,
)
from ._version import __version__
