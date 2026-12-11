#include "host_proto.h"

#include <string.h>

uint16_t casambi_crc16_ccitt(const uint8_t *data, size_t len)
{
    uint16_t crc = 0xFFFFU;
    for (size_t i = 0; i < len; i++) {
        crc ^= (uint16_t)data[i] << 8;
        for (int bit = 0; bit < 8; bit++) {
            if (crc & 0x8000U) {
                crc = (uint16_t)((crc << 1) ^ 0x1021U);
            } else {
                crc = (uint16_t)(crc << 1);
            }
        }
    }
    return crc;
}

size_t casambi_cobs_encode(const uint8_t *src, size_t src_len, uint8_t *dst, size_t dst_cap)
{
    if (dst_cap < 2U) {
        return 0U;
    }

    size_t read_idx = 0U;
    size_t write_idx = 1U;
    size_t code_idx = 0U;
    uint8_t code = 1U;

    while (read_idx < src_len) {
        if (src[read_idx] == 0U) {
            dst[code_idx] = code;
            code = 1U;
            code_idx = write_idx++;
            if (write_idx > dst_cap) {
                return 0U;
            }
            read_idx++;
        } else {
            if (write_idx >= dst_cap) {
                return 0U;
            }
            dst[write_idx++] = src[read_idx++];
            code++;
            if (code == 0xFFU) {
                dst[code_idx] = code;
                code = 1U;
                code_idx = write_idx++;
                if (write_idx > dst_cap && read_idx < src_len) {
                    return 0U;
                }
            }
        }
    }

    if (code_idx >= dst_cap) {
        return 0U;
    }
    dst[code_idx] = code;
    return write_idx;
}

size_t casambi_cobs_decode(const uint8_t *src, size_t src_len, uint8_t *dst, size_t dst_cap)
{
    if (src_len == 0U) {
        return 0U;
    }

    size_t read_idx = 0U;
    size_t write_idx = 0U;

    while (read_idx < src_len) {
        uint8_t code = src[read_idx++];
        if (code == 0U) {
            return 0U;
        }
        size_t copy_len = (size_t)code - 1U;
        if (read_idx + copy_len > src_len) {
            return 0U;
        }
        if (write_idx + copy_len > dst_cap) {
            return 0U;
        }
        for (size_t i = 0; i < copy_len; i++) {
            uint8_t b = src[read_idx++];
            if (b == 0U) {
                return 0U;
            }
            dst[write_idx++] = b;
        }
        if (code < 0xFFU && read_idx < src_len) {
            if (write_idx >= dst_cap) {
                return 0U;
            }
            dst[write_idx++] = 0U;
        }
    }

    return write_idx;
}

size_t casambi_proto_pack(uint8_t msg_type, uint8_t seq,
                          const uint8_t *payload, size_t payload_len,
                          uint8_t *out_buf, size_t out_cap)
{
    uint8_t raw[PROTO_MAX_FRAME_SIZE];
    if (payload_len + 4U > sizeof(raw)) {
        return 0U;
    }

    raw[0] = msg_type;
    raw[1] = seq;
    if (payload_len > 0U && payload != NULL) {
        memcpy(&raw[2], payload, payload_len);
    }
    uint16_t crc = casambi_crc16_ccitt(raw, payload_len + 2U);
    raw[payload_len + 2U] = (uint8_t)(crc & 0xFFU);
    raw[payload_len + 3U] = (uint8_t)((crc >> 8) & 0xFFU);

    if (out_cap < 2U) {
        return 0U;
    }
    size_t enc_len = casambi_cobs_encode(raw, payload_len + 4U, out_buf, out_cap - 1U);
    if (enc_len == 0U) {
        return 0U;
    }
    out_buf[enc_len++] = 0x00U;
    return enc_len;
}

bool casambi_proto_unpack(const uint8_t *encoded, size_t encoded_len,
                          uint8_t *msg_type, uint8_t *seq,
                          uint8_t *payload_out, size_t payload_cap,
                          size_t *payload_len_out)
{
    uint8_t raw[PROTO_MAX_FRAME_SIZE];
    size_t dec_len = casambi_cobs_decode(encoded, encoded_len, raw, sizeof(raw));
    if (dec_len < 4U) {
        return false;
    }

    uint16_t expected_crc = casambi_crc16_ccitt(raw, dec_len - 2U);
    uint16_t got_crc = (uint16_t)raw[dec_len - 2U] | ((uint16_t)raw[dec_len - 1U] << 8);
    if (expected_crc != got_crc) {
        return false;
    }

    size_t plen = dec_len - 4U;
    if (plen > payload_cap) {
        return false;
    }
    *msg_type = raw[0];
    *seq = raw[1];
    if (plen > 0U && payload_out != NULL) {
        memcpy(payload_out, &raw[2], plen);
    }
    *payload_len_out = plen;
    return true;
}
