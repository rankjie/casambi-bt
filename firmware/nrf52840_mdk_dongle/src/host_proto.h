#ifndef CASAMBI_HOST_PROTO_H
#define CASAMBI_HOST_PROTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CASAMBI_PROTO_VERSION    1U
#define CASAMBI_FW_MAJOR         1U
#define CASAMBI_FW_MINOR         0U

/* Board identifiers reported in EVT_PONG */
#define CASAMBI_BOARD_MDK_DONGLE 1U
#define CASAMBI_BOARD_PCA10059   2U

/* Capability flags reported in EVT_PONG */
#define CASAMBI_CAP_MESH_RX      (1U << 0)
#define CASAMBI_CAP_MESH_TX      (1U << 1)
#define CASAMBI_CAP_BLE_ADV_RX   (1U << 2)

/* Host -> Dongle commands */
#define CMD_PING                 0x01U
#define CMD_SET_CONFIG           0x02U
#define CMD_TX_FRAME             0x03U
#define CMD_STOP                 0x04U
#define CMD_GET_STATS            0x05U

/* Dongle -> Host events */
#define EVT_PONG                 0x81U
#define EVT_ACK                  0x82U
#define EVT_RX_FRAME             0x83U
#define EVT_TX_DONE              0x84U
#define EVT_STATS                0x85U

/* Status codes */
#define STATUS_OK                0x00U
#define STATUS_ERR_INVALID       0x01U
#define STATUS_ERR_TX_DISABLED   0x02U
#define STATUS_ERR_BUSY          0x03U
#define STATUS_ERR_NOT_READY     0x04U

/* Config flags (CMD_SET_CONFIG byte 9) */
#define CFG_FLAG_BLE_ADV_RX      (1U << 0)
#define CFG_FLAG_ENABLE_TX       (1U << 1)
#define CFG_FLAG_LED_ENABLE      (1U << 2)

/* Maximum unencoded frame payload (header + max 224B radio PDU + metadata) */
#define PROTO_MAX_FRAME_SIZE     260U
#define PROTO_MAX_ENCODED_SIZE   (PROTO_MAX_FRAME_SIZE + 8U)

uint16_t casambi_crc16_ccitt(const uint8_t *data, size_t len);

/* COBS encode/decode (returns output length, or 0 on error) */
size_t casambi_cobs_encode(const uint8_t *src, size_t src_len, uint8_t *dst, size_t dst_cap);
size_t casambi_cobs_decode(const uint8_t *src, size_t src_len, uint8_t *dst, size_t dst_cap);

/* Pack [msg_type][seq][payload][crc16_le] -> COBS + trailing 0x00 delimiter */
size_t casambi_proto_pack(uint8_t msg_type, uint8_t seq,
                          const uint8_t *payload, size_t payload_len,
                          uint8_t *out_buf, size_t out_cap);

/* Unpack one COBS buffer (without trailing 0x00) -> validates CRC16 */
bool casambi_proto_unpack(const uint8_t *encoded, size_t encoded_len,
                          uint8_t *msg_type, uint8_t *seq,
                          uint8_t *payload_out, size_t payload_cap,
                          size_t *payload_len_out);

#ifdef __cplusplus
}
#endif

#endif /* CASAMBI_HOST_PROTO_H */
