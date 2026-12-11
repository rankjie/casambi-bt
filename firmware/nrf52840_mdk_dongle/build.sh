#!/usr/bin/env bash
set -euo pipefail

# Build Casambi RF Mesh USB Dongle firmware (.uf2 + .hex) for nRF52840 MDK USB Dongle.
# Usage:
#   ./build.sh                            # defaults to nrf52840_mdk_usb_dongle
#   ./build.sh nrf52840dongle_nrf52840    # build for Nordic PCA10059 instead

BOARD="${1:-nrf52840_mdk_usb_dongle}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_DIR="${SCRIPT_DIR}/dist"
mkdir -p "${OUT_DIR}"

if command -v west >/dev/null 2>&1 && [[ -n "${ZEPHYR_BASE:-}" ]]; then
    echo "Building with local Zephyr (board=${BOARD})..."
    west build -p auto -b "${BOARD}" -d "${SCRIPT_DIR}/build-${BOARD}" "${SCRIPT_DIR}"
    cp "${SCRIPT_DIR}/build-${BOARD}/zephyr/zephyr.uf2" "${OUT_DIR}/casambi_mesh_${BOARD}.uf2"
    cp "${SCRIPT_DIR}/build-${BOARD}/zephyr/zephyr.hex" "${OUT_DIR}/casambi_mesh_${BOARD}.hex"
elif command -v docker >/dev/null 2>&1; then
    echo "Local Zephyr not found; building with Zephyr Docker image (board=${BOARD})..."
    docker run --rm \
        -v "${SCRIPT_DIR}:/workdir/app" \
        -w /workdir \
        ghcr.io/zephyrproject-rtos/zephyr-build:v0.27.4 \
        bash -c "
            set -e
            if [ ! -d /workdir/zephyr ]; then
                west init -m https://github.com/zephyrproject-rtos/zephyr --mr v3.7.1 /workdir/ws
                cd /workdir/ws && west update hal_nordic cmsis
            fi
            export ZEPHYR_BASE=/workdir/ws/zephyr
            west build -p always -b ${BOARD} -d /workdir/app/build-${BOARD} /workdir/app
            cp /workdir/app/build-${BOARD}/zephyr/zephyr.uf2 /workdir/app/dist/casambi_mesh_${BOARD}.uf2
            cp /workdir/app/build-${BOARD}/zephyr/zephyr.hex /workdir/app/dist/casambi_mesh_${BOARD}.hex
        "
else
    echo "Error: install Zephyr (west + ZEPHYR_BASE) or Docker to build the nRF52840 firmware." >&2
    exit 1
fi

echo "Artifacts ready:"
ls -lh "${OUT_DIR}/casambi_mesh_${BOARD}."*
