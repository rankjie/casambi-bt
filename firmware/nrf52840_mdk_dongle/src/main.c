#include "casambi_radio.h"
#include "host_proto.h"

#include <string.h>
#include <zephyr/device.h>
#include <zephyr/drivers/gpio.h>
#include <zephyr/drivers/uart.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/ring_buffer.h>
#include <zephyr/usb/usb_device.h>

#define USB_RX_RING_SIZE  1024U
#define USB_TX_RING_SIZE  2048U

RING_BUF_DECLARE(g_usb_rx_ring, USB_RX_RING_SIZE);
RING_BUF_DECLARE(g_usb_tx_ring, USB_TX_RING_SIZE);

static const struct device *g_cdc_dev;
static bool g_led_enabled = true;

#if DT_NODE_EXISTS(DT_ALIAS(led0))
static const struct gpio_dt_spec g_led_r = GPIO_DT_SPEC_GET(DT_ALIAS(led0), gpios);
#endif
#if DT_NODE_EXISTS(DT_ALIAS(led1))
static const struct gpio_dt_spec g_led_g = GPIO_DT_SPEC_GET(DT_ALIAS(led1), gpios);
#endif
#if DT_NODE_EXISTS(DT_ALIAS(led2))
static const struct gpio_dt_spec g_led_b = GPIO_DT_SPEC_GET(DT_ALIAS(led2), gpios);
#endif

static void leds_init(void)
{
#if DT_NODE_EXISTS(DT_ALIAS(led0))
    if (gpio_is_ready_dt(&g_led_r)) {
        gpio_pin_configure_dt(&g_led_r, GPIO_OUTPUT_INACTIVE);
    }
#endif
#if DT_NODE_EXISTS(DT_ALIAS(led1))
    if (gpio_is_ready_dt(&g_led_g)) {
        gpio_pin_configure_dt(&g_led_g, GPIO_OUTPUT_INACTIVE);
    }
#endif
#if DT_NODE_EXISTS(DT_ALIAS(led2))
    if (gpio_is_ready_dt(&g_led_b)) {
        gpio_pin_configure_dt(&g_led_b, GPIO_OUTPUT_INACTIVE);
    }
#endif
}

static void leds_set(bool r, bool g, bool b)
{
    if (!g_led_enabled) {
        r = g = b = false;
    }
#if DT_NODE_EXISTS(DT_ALIAS(led0))
    if (gpio_is_ready_dt(&g_led_r)) {
        gpio_pin_set_dt(&g_led_r, r ? 1 : 0);
    }
#endif
#if DT_NODE_EXISTS(DT_ALIAS(led1))
    if (gpio_is_ready_dt(&g_led_g)) {
        gpio_pin_set_dt(&g_led_g, g ? 1 : 0);
    }
#endif
#if DT_NODE_EXISTS(DT_ALIAS(led2))
    if (gpio_is_ready_dt(&g_led_b)) {
        gpio_pin_set_dt(&g_led_b, b ? 1 : 0);
    }
#endif
}

static void cdc_isr_callback(const struct device *dev, void *user_data)
{
    ARG_UNUSED(user_data);

    while (uart_irq_update(dev) && uart_irq_is_pending(dev)) {
        if (uart_irq_rx_ready(dev)) {
            uint8_t buf[64];
            int recv = uart_fifo_read(dev, buf, sizeof(buf));
            if (recv > 0) {
                ring_buf_put(&g_usb_rx_ring, buf, (uint32_t)recv);
            }
        }
        if (uart_irq_tx_ready(dev)) {
            uint8_t *data = NULL;
            uint32_t len = ring_buf_get_claim(&g_usb_tx_ring, &data, 64U);
            if (len > 0U) {
                int sent = uart_fifo_fill(dev, data, (int)len);
                ring_buf_get_finish(&g_usb_tx_ring, sent > 0 ? (uint32_t)sent : 0U);
            } else {
                uart_irq_tx_disable(dev);
            }
        }
    }
}

static void usb_send_frame(uint8_t msg_type, uint8_t seq,
                           const uint8_t *payload, size_t payload_len)
{
    uint8_t encoded[PROTO_MAX_ENCODED_SIZE];
    size_t enc_len = casambi_proto_pack(msg_type, seq, payload, payload_len,
                                        encoded, sizeof(encoded));
    if (enc_len == 0U || g_cdc_dev == NULL) {
        return;
    }

    if (ring_buf_space_get(&g_usb_tx_ring) >= enc_len) {
        ring_buf_put(&g_usb_tx_ring, encoded, (uint32_t)enc_len);
        uart_irq_tx_enable(g_cdc_dev);
    }
}

static void put_u32_le(uint8_t *dst, uint32_t val)
{
    dst[0] = (uint8_t)(val & 0xFFU);
    dst[1] = (uint8_t)((val >> 8) & 0xFFU);
    dst[2] = (uint8_t)((val >> 16) & 0xFFU);
    dst[3] = (uint8_t)((val >> 24) & 0xFFU);
}

static uint16_t get_u16_le(const uint8_t *src)
{
    return (uint16_t)src[0] | ((uint16_t)src[1] << 8);
}

static void handle_command(uint8_t cmd, uint8_t seq, const uint8_t *payload, size_t len)
{
    switch (cmd) {
    case CMD_PING: {
        uint8_t board_id = CASAMBI_BOARD_MDK_DONGLE;
#if defined(CONFIG_BOARD_NRF52840DONGLE) || defined(CONFIG_BOARD_NRF52840DONGLE_NRF52840)
        board_id = CASAMBI_BOARD_PCA10059;
#endif
        uint8_t resp[5] = {
            CASAMBI_PROTO_VERSION,
            CASAMBI_FW_MAJOR,
            CASAMBI_FW_MINOR,
            board_id,
            CASAMBI_CAP_MESH_RX | CASAMBI_CAP_MESH_TX | CASAMBI_CAP_BLE_ADV_RX,
        };
        usb_send_frame(EVT_PONG, seq, resp, sizeof(resp));
        break;
    }

    case CMD_SET_CONFIG: {
        uint8_t status = STATUS_ERR_INVALID;
        if (len >= 13U) {
            casambi_radio_config_t cfg;
            memcpy(cfg.uuid, &payload[0], 6U);
            cfg.ch0_freq = payload[6];
            cfg.ch1_freq = payload[7];
            cfg.radio_mode = payload[8];
            cfg.flags = payload[9];
            cfg.dwell_ms = get_u16_le(&payload[10]);
            cfg.tx_power = (int8_t)payload[12];
            g_led_enabled = (cfg.flags & CFG_FLAG_LED_ENABLE) != 0U;
            if (casambi_radio_configure(&cfg)) {
                status = STATUS_OK;
                leds_set(false, true, false);
            }
        }
        uint8_t ack[2] = { CMD_SET_CONFIG, status };
        usb_send_frame(EVT_ACK, seq, ack, sizeof(ack));
        break;
    }

    case CMD_TX_FRAME: {
        uint8_t tx_count = 0U;
        uint8_t status = STATUS_ERR_INVALID;
        if (len >= 20U) { /* 4B header + min 16B Casambi mesh PDU */
            uint8_t ch_mask = payload[0];
            uint8_t repeats = payload[1];
            uint16_t interval_ms = get_u16_le(&payload[2]);
            leds_set(true, false, true);
            status = casambi_radio_tx_frame(ch_mask, repeats, interval_ms,
                                            &payload[4], len - 4U, &tx_count);
            leds_set(false, casambi_radio_is_running(), !casambi_radio_is_running());
        }
        uint8_t done[2] = { status, tx_count };
        usb_send_frame(EVT_TX_DONE, seq, done, sizeof(done));
        break;
    }

    case CMD_STOP: {
        casambi_radio_stop();
        leds_set(false, false, true);
        uint8_t ack[2] = { CMD_STOP, STATUS_OK };
        usb_send_frame(EVT_ACK, seq, ack, sizeof(ack));
        break;
    }

    case CMD_GET_STATS: {
        casambi_radio_stats_t st;
        casambi_radio_get_stats(&st);
        uint8_t resp[24];
        put_u32_le(&resp[0], st.rx_ok);
        put_u32_le(&resp[4], st.rx_crc_err);
        put_u32_le(&resp[8], st.rx_dropped);
        put_u32_le(&resp[12], st.tx_ok);
        put_u32_le(&resp[16], st.tx_err);
        put_u32_le(&resp[20], (uint32_t)k_uptime_get());
        usb_send_frame(EVT_STATS, seq, resp, sizeof(resp));
        break;
    }

    default: {
        uint8_t ack[2] = { cmd, STATUS_ERR_INVALID };
        usb_send_frame(EVT_ACK, seq, ack, sizeof(ack));
        break;
    }
    }
}

int main(void)
{
    leds_init();
    leds_set(false, false, true); /* Blue = idle / awaiting host config */

    g_cdc_dev = DEVICE_DT_GET_ONE(zephyr_cdc_acm_uart);
    if (!device_is_ready(g_cdc_dev)) {
        leds_set(true, false, false);
        return -1;
    }

    if (usb_enable(NULL) != 0) {
        leds_set(true, false, false);
        return -1;
    }

    uart_irq_callback_set(g_cdc_dev, cdc_isr_callback);
    uart_irq_rx_enable(g_cdc_dev);

    casambi_radio_init();

    uint8_t cmd_enc[PROTO_MAX_ENCODED_SIZE];
    size_t cmd_enc_len = 0U;
    bool cmd_overflow = false;
    uint8_t rx_seq = 0U;

    while (1) {
        /* 1. Channel hopping tick */
        casambi_radio_hop_tick();

        /* 2. Drain decoded commands from USB CDC RX ring */
        uint8_t byte_in;
        while (ring_buf_get(&g_usb_rx_ring, &byte_in, 1U) == 1U) {
            if (byte_in == 0x00U) {
                if (!cmd_overflow && cmd_enc_len > 0U) {
                    uint8_t msg_type = 0U;
                    uint8_t seq = 0U;
                    uint8_t payload[PROTO_MAX_FRAME_SIZE];
                    size_t plen = 0U;
                    if (casambi_proto_unpack(cmd_enc, cmd_enc_len,
                                             &msg_type, &seq,
                                             payload, sizeof(payload), &plen)) {
                        handle_command(msg_type, seq, payload, plen);
                    }
                }
                cmd_enc_len = 0U;
                cmd_overflow = false;
            } else if (!cmd_overflow && cmd_enc_len < sizeof(cmd_enc)) {
                cmd_enc[cmd_enc_len++] = byte_in;
            } else {
                /* Oversized garbage frame: drop all bytes until next 0x00 delimiter */
                cmd_enc_len = 0U;
                cmd_overflow = true;
            }
        }

        /* 3. Forward captured RF Mesh / BLE Adv packets to host */
        casambi_rx_packet_t pkt;
        while (casambi_radio_pop_rx(&pkt)) {
            uint8_t evt_payload[8U + CASAMBI_MAX_PDU_LEN];
            put_u32_le(&evt_payload[0], pkt.timestamp_us);
            evt_payload[4] = pkt.freq_offset;
            evt_payload[5] = (uint8_t)pkt.rssi_dbm;
            evt_payload[6] = pkt.rxmatch;
            evt_payload[7] = pkt.flags;
            memcpy(&evt_payload[8], pkt.pdu, pkt.pdu_len);
            usb_send_frame(EVT_RX_FRAME, rx_seq++, evt_payload, 8U + pkt.pdu_len);
        }

        k_sleep(K_MSEC(1));
    }

    return 0;
}
