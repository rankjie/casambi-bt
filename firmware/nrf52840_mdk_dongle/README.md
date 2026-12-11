# Casambi Evolution RF Mesh USB Dongle Firmware (nRF52840)

Bare-metal `NRF_RADIO` + USB CDC ACM bridge firmware for **GeeekPi / Makerdiary nRF52840 MDK USB Dongle** (`nrf52840_mdk_usb_dongle`) and **Nordic PCA10059** (`nrf52840dongle_nrf52840`).

## Architecture

- **Thin RF bridge, zero secrets on flash:** All Casambi network keys (`mesh_key = fold_sha256(uuid || managerKey)`), AES-128-CTR decryption/encryption, AES-128-CMAC authentication, and mesh packet decoding live in Python (`CasambiBt._mesh_crypto` + `CasambiBt._dongle_client`).
- **Exact Casambi Evolution RF PHY** (verified from Evolution firmware `v46.1` `0x1dc38`/`0x1cfe4` and `v50.0` `0x1e6ec`):
  - Odd MHz mesh channels: `2400 + (ch % 40) * 2 + 1`
  - Proprietary Nordic `Nrf_2Mbit` (`RADIO->MODE = 1`), plus `Ble_1Mbit`, `Nrf_250Kbit`, `Ble_LR125Kbit`, `Ble_LR500Kbit`
  - Custom Access Address (`BASE0 = u32_le(uuid[0..3]) << 8`, `PREFIX0 = uuid[0]`) + BLE Adv (`0x8E89BED6`)
  - 222-byte `MAXLEN`, `DATAWHITEIV = freq_offset`, `CRCPOLY = 0x00065B`, `CRCINIT = 0x555555`
- **Phase 1 + Phase 2 ready:**
  - **Passive RX (`EVT_RX_FRAME`):** Hops between both mesh channels (and optionally BLE Adv channels 37/38/39), forwarding every CRC-valid frame with microsecond timestamp, channel, RSSI, and access-address match.
  - **Active TX (`CMD_TX_FRAME`):** Switches `NRF_RADIO` to TX on demand, blasts signed/encrypted Casambi `pkt_type 3` invocation (or `pkt_type 2` heartbeat) frames across both mesh channels, and returns to RX in < 200 µs.

## Flashing (UF2 Drag-and-Drop on nRF52840 MDK USB Dongle)

1. Build the `.uf2` image:
   ```bash
   chmod +x build.sh
   ./build.sh nrf52840_mdk_usb_dongle
   ```
2. Hold the physical button on the nRF52840 MDK USB Dongle while plugging it into USB.
3. Release the button — the RGB LED turns solid green and a USB drive named **`UF2BOOT`** (or `MDK-DONGLE`) appears.
4. Drag `dist/casambi_mesh_nrf52840_mdk_dongle.uf2` onto `UF2BOOT`. The dongle reboots automatically with a blue LED (idle, waiting for host configuration) and turns green once connected to `casambi-bt` / Home Assistant.

## Host-Side Protocol Unit Test

```bash
cc -Wall -Wextra -Werror -Isrc src/host_proto.c tests/test_host_proto.c -o /tmp/test_host_proto && /tmp/test_host_proto
```
