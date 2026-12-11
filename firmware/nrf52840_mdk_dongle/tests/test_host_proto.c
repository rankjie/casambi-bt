#include "host_proto.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
    /* Verify standard CRC16-CCITT vector "123456789" == 0x29B1 */
    const uint8_t vec[] = "123456789";
    assert(casambi_crc16_ccitt(vec, 9) == 0x29B1U);

    /* Round-trip pack/unpack with embedded zeros and 0xFF bytes */
    uint8_t payload[] = { 0x00, 0x01, 0x00, 0xFF, 0x2A, 0xCC, 0x3F, 0xC4, 0x84, 0x12, 0x00 };
    uint8_t wire[PROTO_MAX_ENCODED_SIZE];
    size_t wire_len = casambi_proto_pack(CMD_SET_CONFIG, 0x42, payload, sizeof(payload),
                                         wire, sizeof(wire));
    assert(wire_len > sizeof(payload) + 4U);
    assert(wire[wire_len - 1U] == 0x00U);
    for (size_t i = 0; i + 1U < wire_len; i++) {
        assert(wire[i] != 0x00U);
    }

    uint8_t msg_type = 0, seq = 0;
    uint8_t out[PROTO_MAX_FRAME_SIZE];
    size_t out_len = 0;
    assert(casambi_proto_unpack(wire, wire_len - 1U, &msg_type, &seq,
                                out, sizeof(out), &out_len));
    assert(msg_type == CMD_SET_CONFIG);
    assert(seq == 0x42);
    assert(out_len == sizeof(payload));
    assert(memcmp(out, payload, sizeof(payload)) == 0);

    /* Corrupted byte must fail CRC */
    wire[2] ^= 0x01U;
    assert(!casambi_proto_unpack(wire, wire_len - 1U, &msg_type, &seq,
                                 out, sizeof(out), &out_len));

    /* Maximum-sized RX frame (8B metadata + 224B PDU = 232B) */
    uint8_t max_payload[232];
    for (size_t i = 0; i < sizeof(max_payload); i++) {
        max_payload[i] = (uint8_t)(i & 0xFFU);
    }
    wire_len = casambi_proto_pack(EVT_RX_FRAME, 0x99, max_payload, sizeof(max_payload),
                                  wire, sizeof(wire));
    assert(wire_len > 0U && wire[wire_len - 1U] == 0x00U);
    assert(casambi_proto_unpack(wire, wire_len - 1U, &msg_type, &seq,
                                out, sizeof(out), &out_len));
    assert(msg_type == EVT_RX_FRAME && seq == 0x99 && out_len == sizeof(max_payload));
    assert(memcmp(out, max_payload, sizeof(max_payload)) == 0);

    printf("host_proto C unit tests PASSED!\n");
    return 0;
}
