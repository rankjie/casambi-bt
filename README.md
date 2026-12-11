![PyPI](https://img.shields.io/pypi/v/casambi-bt-revamped)
[![Discord](https://img.shields.io/discord/1186445089317326888)](https://discord.gg/jgZVugfx)

# Casambi Bluetooth Revamped - Python library for Casambi networks

This is a customized fork of the original [casambi-bt](https://github.com/lkempf/casambi-bt) library with additional features and should only be used for special needs:

- **Full real-time mesh events (EVO)** - Enables the firmware's gateway invocation-mirror flag (`0x03`) during EVO key exchange so all live mesh invocations stream over BLE GATT Type 7 (no extra hardware)
- **Direct RF Mesh via nRF52840 USB Dongle (EVO, optional hardware)** - Joins the 2.4 GHz Casambi Evolution RF mesh directly over USB serial (passive RX + Phase-2 active TX control) with zero BLE GATT contention and raw wireless-switch event capture
- **Switch event support** - Receive button press/release/hold events from Casambi switches (wired + wireless)
- **Improved relay status handling** - Better support for relay units
- **Classic protocol (experimental)** - Basic unit control for Classic (legacy) firmware networks
- **Bug fixes and improvements** - Various fixes based on real-world usage

This library provides a bluetooth interface to Casambi-based lights. It is not associated with Casambi.

For Home Assistant integration using this library, see [casambi-bt-hass](https://github.com/rankjie/casambi-bt-hass).

## Getting started

This library is available on PyPi:

```
pip install casambi-bt-revamped
```

Have a look at `demo.py` for a small example.

### Switch Event Support

This library supports receiving physical switch events as a decoded stream of INVOCATION frames (ground truth from the official Android app).

Semantic event types supported by the capture-derived switch decoder:
- `button_press`
- `button_release` (short press; `press_duration_ms` is set when reported by the switch itself)
- `button_hold` (long press threshold reached)
- `button_release_after_hold`
- `input_event` (NotifyInput frame with an unknown code; diagnostics only)

Every event also carries `source` (`button_event` = the switch's own ButtonEvent stream,
`notify_input` = NotifyInput stream) and `held` (True for hold / release-after-hold).

```python
from CasambiBt import Casambi

def handle_switch_event(event_data):
    print(
        "Switch event:",
        {
            "unit_id": event_data.get("unit_id"),
            "button": event_data.get("button"),
            "event": event_data.get("event"),
            # INVOCATION metadata (useful for debugging/correlation)
            "event_id": event_data.get("event_id"),
            "opcode": event_data.get("opcode"),
            "target_type": event_data.get("target_type"),
            "origin": event_data.get("origin"),
            "age": event_data.get("age"),
            # NotifyInput fields (target_type=0x12)
            "input_code": event_data.get("input_code"),
            "input_channel": event_data.get("input_channel"),
            "input_value16": event_data.get("input_value16"),
            "input_mapped_event": event_data.get("input_mapped_event"),
        },
    )

casa = Casambi()
# ... connect to network ...

# Register switch event handler
casa.registerSwitchEventHandler(handle_switch_event)

# Events will be received when buttons are pressed/released
```

Notes:
- Wireless (battery) switches send a "button stream" (target_type `0x06`) for press/release with the press duration; a mains unit additionally reports the same action as NotifyInput (target_type `0x12`), which is also the only carrier of hold.
- Wired switches often only send NotifyInput (target_type `0x12`); its `input_code` is mapped into `button_press/button_release/...`.
- Mesh copies are suppressed by invocation identity for at least 3 seconds, extended to the declared lifetime when longer. The legacy switch API also pairs ButtonEvent and NotifyInput reports by count within 3 seconds. That heuristic can consume a real event when rapid clicks have complementary losses across the two sources. Its 500 ms long-press threshold and four-gang button labels are capture-derived assumptions.
- **Known firmware limitation (wireless switches missing `button_press`):** Battery/wireless switches emit `ButtonEvent` frames (`target_type=0x06`, `flags=0x0803`) with `unique=0` and a 1-second lifetime. In Evolution firmware (`v46.1` `0x1563c`), non-unique invocations deduplicate by `(opcode, target)` — i.e., the same switch and button — so a quick release (~130–200 ms later, with smaller `age`) can overwrite an un-flushed press in-place inside the gateway node's invocation table (or along mesh relays) before GATT notifies the client. Enabling `flags=0x03` does **not** eliminate this overwrite because `0x06`/`0x12` were already passed by the standard filter. Because mains units also forward `NotifyInput` for `release`/`hold` (never `press`), `button_release` is substantially more reliable than `button_press` on wireless switches.
  - **Mitigations:** (1) Trigger short-press automations on `button_release` rather than `button_press`; (2) connect to a mains GATT node physically close to the wireless switch (`networkAddress` / node pinning) to minimize relay latency; (3) use the optional **nRF52840 USB RF Mesh Dongle** transport below to receive every raw RF `pkt_type 3` press directly off the air without gateway overwrite.

### Direct RF Mesh via nRF52840 USB Dongle (Optional Hardware)

For **Evolution (EVO)** networks, you can bypass Bluetooth GATT completely and connect directly to the proprietary 2.4 GHz Casambi RF Mesh using a flashed Nordic nRF52840 USB Dongle (such as the **Makerdiary / GeeekPi nRF52840 MDK USB Dongle** with drag-and-drop UF2 bootloader, or the Nordic PCA10059):

- **Zero wireless-switch `button_press` loss:** Captures every raw `pkt_type 3` / `pkt_type 9` RF mesh packet off the air before any gateway invocation-table slot overwrite occurs.
- **No BLE GATT contention:** Leaves the official Casambi mobile app free to connect to any luminaire at any time, and avoids Linux BlueZ / ESPHome proxy disconnects.
- **Phase-2 active RF control (TX):** All standard control methods (`setLevel`, `turnOn`, `setTemperature`, `setColor`, `switchToScene`, etc.) encrypt and transmit firmware-verified `pkt_type 3` mesh invocations directly on both network RF channels (`dongleTxEnabled=True`). Set `dongleTxEnabled=False` to run as a purely passive RF mesh sniffer.
- **Zero secrets in dongle flash:** The dongle firmware acts as a thin COBS-framed `NRF_RADIO` bridge; all AES-128-CTR/CMAC cryptography and network keys remain on the host in Python.

Install with the optional `dongle` extra (`pyserial`):

```bash
pip install "casambi-bt-revamped[dongle]"
```

Connect using `donglePort` (no Bluetooth adapter required once the network configuration is cached or fetched from cloud):

```python
from CasambiBt import Casambi, discover_dongles

dongles = discover_dongles()
casa = Casambi()
await casa.connect(
    "11:22:33:44:55:66",
    "your-network-password",  # or "" with forceOffline=True if cached
    preferCache=True,
    donglePort=dongles[0].device,
    dongleTxEnabled=True,     # False for passive RF sniffer mode
    dongleUnitId=None,        # Auto-picks an unused mesh ID (250..1)
)
```

See [firmware/nrf52840_mdk_dongle/README.md](firmware/nrf52840_mdk_dongle/README.md) for `.uf2` firmware build and drag-and-drop flashing instructions.

### Selecting a GATT node

Pass a node's `BLEDevice` to `connect` and set `networkAddress` to the original
network MAC address. Cloud access and cached keys continue to use that network
identity while the Bluetooth connection uses the selected node. Omitting
`networkAddress` preserves the existing connection behavior.

### Network Events

`registerNetworkEventHandler` exposes profile-driven state changes (`source="unit_state"`) and type 7 protocol invocations (`source="invocation"`) for the whole connected network.

On **Evolution (EVO)** networks, this library sends the firmware-verified key-exchange trailer `0x0D, 0x03` (protocol version 13 + flags `0x01 | 0x02`) by default. Setting flag bit `0x02` instructs the connected Casambi node to bypass its default Type 7 opcode/target filter (verified in Evolution firmware `v46.1` and `v50.0`) and mirror **all live mesh invocations** over GATT Type 7 — including unit/group/scene control commands (`FunctionSetLevel`, `FunctionSetTemperature`, `FunctionSetColorHS/XY`, `FunctionSceneSwitch`, `FunctionSetState`), presence/absence reports (`FunctionPresence`, `FunctionAbsence`), response traces (`FunctionResponseTrace`), and switch/input streams (`ButtonEvent`, `NotifyInput`) — without requiring dedicated RF mesh hardware.

- Decoded rows include structured target metadata (`target_type`, `target_type_name`, `target_id`, `target_name`, and `target_units` for `unit_bitmap` targets) and human-readable summaries for verified lighting/scene/presence controls.
- Generic, parameter, vendor, DALI, system-service, and response payloads remain intentionally opaque (headers and length only).
- `ButtonEvent` and `NotifyInput` remain separate observations without the legacy switch API's cross-source pairing or inferred long-press threshold; `SwitchEventStreamDecoder` cleanly ignores non-switch invocations.
- To restore the official Android app's filtered Type 7 mode (`0x0D, 0x01`), pass `connect(..., allInvocations=False)` or set `CASAMBI_BT_EVO_ALL_INVOCATIONS=0`.

The local Mac viewer uses WebSocket updates, preserves expanded details, supports optional LAN listeners and saves event history across restarts. See [Network Events](docs/network-events.md) for the API, firmware/protocol evidence and demo commands.

For the parsing details and field layout, see `doc/PROTOCOL_PARSING.md`.

### Offline start and backups

The bluetooth connection never needs the cloud; only the network configuration
comes from it.

- `connect(..., preferCache=True)` starts from the cached configuration without
  contacting the cloud. `refreshNetwork(password)` then downloads a newer
  configuration into the cache (applied by the next connect) and returns whether
  there was one.
- Cloud outages, rate limits and 5xx answers fall back to the cache.
  `AuthenticationError.status_code` is 401 for a rejected password and 410 for a
  revoked session; an unusable cloud raises `CloudUnavailableError`.
- `exportOfflineBackup()` returns a JSON-serializable backup (configuration
  including the network keys, unit type fixtures). `importOfflineBackup(backup)`
  writes it into the cache of another installation, after which
  `connect(..., forceOffline=True)` works without the cloud.

### Classic (Legacy Firmware) Support (Experimental)

This library can also connect to **Classic** Casambi networks and send **unit control** commands.

How it works (ground truth: the bundled Android app sources):
- Classic devices expose a CMAC-signed data channel (`ca51`/`ca52`) or a "Classic conformant" signed channel on the EVO UUID.
- The cloud network JSON exposes `visitorKey` / `managerKey` (hex strings) instead of an EVO `keyStore`.
- Commands are signed with AES-CMAC and sent as Classic "command records" (see `doc/PROTOCOL_PARSING.md`).

Environment flags:
- `CASAMBI_BT_EVO_ALL_INVOCATIONS=0` to disable EVO full-mesh Type 7 mirroring (`byte 66 = 0x03`) and fall back to the Android app's filtered mode (`0x01`)
- `CASAMBI_BT_DISABLE_CLASSIC=1` to refuse Classic connections (fail fast)
- `CASAMBI_BT_CLASSIC_USE_MANAGER=1` to sign with the 16-byte manager signature (default is visitor/4-byte prefix)
- `CASAMBI_BT_LOG_RAW_NOTIFIES=1` to enable very verbose per-notify hexdumps (mainly for Classic debugging)

### MacOS

MacOS [does not expose the Bluetooth MAC address via their official API](https://github.com/hbldh/bleak/issues/140),
if you're running this library on MacOS, it will use an undocumented IOBluetooth API to get the MAC Address.
Without the real MAC address the integration with Casambi will not work.
If you're running into problems fetching the MAC address on MacOS, try it on a Raspberry Pi.

### Casambi network setup

If you have problems connecting to the network please check that your network is configured appropriately before creating an issue. The network I test this with uses the **Evoultion firmware** and is configured as follows (screenshots are for the iOS app but the Android app should look very similar):

![Gateway settings](/doc/img/gateway.png)
![Network settings](/doc/img/network.png)
![Performance settings](/doc/img/perf.png)

## Development / Offline Testing

This repo includes log-driven unit tests for switch parsing:

```bash
cd casambi-bt
python -m unittest -v
```
