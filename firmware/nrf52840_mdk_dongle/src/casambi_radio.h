#ifndef CASAMBI_RADIO_H
#define CASAMBI_RADIO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CASAMBI_MAX_PDU_LEN     224U /* S0(1) + LENGTH(1) + MAXLEN(222) */
#define CASAMBI_RX_QUEUE_DEPTH  16U

typedef struct {
    uint8_t uuid[6];
    uint8_t ch0_freq;       /* MHz offset above 2400 (e.g. 19 -> 2419 MHz) */
    uint8_t ch1_freq;       /* MHz offset above 2400 (e.g. 45 -> 2445 MHz) */
    uint8_t radio_mode;     /* nRF52 RADIO->MODE value (1 = Nrf_2Mbit) */
    uint8_t flags;          /* CFG_FLAG_* */
    uint16_t dwell_ms;      /* Channel hop dwell interval in ms */
    int8_t tx_power;        /* dBm: -40..+8 */
} casambi_radio_config_t;

typedef struct {
    uint32_t timestamp_us;
    uint8_t freq_offset;
    int8_t rssi_dbm;
    uint8_t rxmatch;        /* 0 = Casambi Mesh AA, 4 = BLE Adv AA */
    uint8_t flags;          /* bit 0 = crc_ok */
    uint16_t pdu_len;
    uint8_t pdu[CASAMBI_MAX_PDU_LEN];
} casambi_rx_packet_t;

typedef struct {
    uint32_t rx_ok;
    uint32_t rx_crc_err;
    uint32_t rx_dropped;
    uint32_t tx_ok;
    uint32_t tx_err;
} casambi_radio_stats_t;

void casambi_radio_init(void);
bool casambi_radio_configure(const casambi_radio_config_t *cfg);
void casambi_radio_stop(void);
bool casambi_radio_is_running(void);

/* Called periodically from main loop to hop between ch0/ch1 (+ optional BLE adv) */
void casambi_radio_hop_tick(void);

/* Pop one received packet from ISR ring buffer (non-blocking) */
bool casambi_radio_pop_rx(casambi_rx_packet_t *out);

/* Blocking TX on requested mesh channels (bit 0 = ch0, bit 1 = ch1), then resumes RX */
uint8_t casambi_radio_tx_frame(uint8_t channel_mask, uint8_t repeat_count,
                               uint16_t repeat_interval_ms,
                               const uint8_t *pdu, size_t pdu_len,
                               uint8_t *tx_count_out);

void casambi_radio_get_stats(casambi_radio_stats_t *out);

#ifdef __cplusplus
}
#endif

#endif /* CASAMBI_RADIO_H */
