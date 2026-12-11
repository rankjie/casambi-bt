#include "casambi_radio.h"
#include "host_proto.h"

#include <string.h>
#include <zephyr/irq.h>
#include <zephyr/kernel.h>
#include <nrfx.h>

/*
 * Bare-metal nRF52840 RADIO driver implementing the exact Casambi Evolution RF Mesh PHY
 * verified from Evolution firmware v46.1 (0x1dc38 / 0x1cfe4) and v50.0 (0x1e6ec):
 *
 *   BASE0       = (u32_le(uuid[0..3]) << 8) & 0xFFFFFFFF
 *   PREFIX0     = uuid[0]
 *   BASE1       = 0x89BED600
 *   PREFIX1     = 0x0000008E (standard BLE Adv AA on logical address 4)
 *   PCNF0       = 0x00000108 (S0LEN=1, LFLEN=8, S1LEN=0; or 0x63800108 for Coded PHY)
 *   PCNF1       = 0x020300DE (WHITEEN=1, ENDIAN=0, BALEN=3, MAXLEN=222)
 *   CRCCNF      = 0x00000103 (SKIPADDR=1, LEN=3)
 *   CRCPOLY     = 0x00065B
 *   CRCINIT     = 0x555555
 *   DATAWHITEIV = freq_offset (or 37/38/39 on BLE adv channels)
 */

#define BLE_ADV_BASE1           0x89BED600UL
#define BLE_ADV_PREFIX1         0x0000008EUL
#define CASAMBI_PCNF0_STANDARD  0x00000108UL
#define CASAMBI_PCNF0_CODED     0x63800108UL
#define CASAMBI_PCNF1           0x020300DEUL
#define CASAMBI_CRCCNF          0x00000103UL
#define CASAMBI_CRCPOLY         0x0000065BUL
#define CASAMBI_CRCINIT         0x00555555UL

typedef struct {
    uint8_t freq_offset;
    uint8_t white_iv;
    uint8_t mode;
    uint32_t rxaddresses;
    bool is_ble_adv;
} radio_slot_t;

static casambi_radio_config_t g_cfg;
static volatile bool g_running = false;
static volatile bool g_tx_active = false;

static radio_slot_t g_slots[5];
static uint8_t g_slot_count = 0U;
static volatile uint8_t g_slot_idx = 0U;
static int64_t g_last_hop_ms = 0;

/* Double-buffered DMA RX buffers so ISR swaps immediately without overwriting */
static uint8_t g_dma_rx[2][CASAMBI_MAX_PDU_LEN] __aligned(4);
static uint8_t g_dma_tx[CASAMBI_MAX_PDU_LEN] __aligned(4);
static volatile uint8_t g_active_dma = 0U;

/* Single-producer (ISR) / single-consumer (main loop) packet queue */
static casambi_rx_packet_t g_rx_queue[CASAMBI_RX_QUEUE_DEPTH];
static volatile uint32_t g_q_head = 0U;
static volatile uint32_t g_q_tail = 0U;

static volatile uint32_t g_stat_rx_ok = 0U;
static volatile uint32_t g_stat_rx_crc_err = 0U;
static volatile uint32_t g_stat_rx_dropped = 0U;
static volatile uint32_t g_stat_tx_ok = 0U;
static volatile uint32_t g_stat_tx_err = 0U;

static void start_hfclk(void)
{
    if ((NRF_CLOCK->HFCLKSTAT & CLOCK_HFCLKSTAT_SRC_Msk) !=
        (CLOCK_HFCLKSTAT_SRC_Xtal << CLOCK_HFCLKSTAT_SRC_Pos)) {
        NRF_CLOCK->EVENTS_HFCLKSTARTED = 0U;
        NRF_CLOCK->TASKS_HFCLKSTART = 1U;
        while (NRF_CLOCK->EVENTS_HFCLKSTARTED == 0U) {
            /* Wait for 32 MHz crystal stabilization (~400 us) */
        }
    }
}

static uint32_t map_tx_power(int8_t dbm)
{
    if (dbm >= 8) {
        return RADIO_TXPOWER_TXPOWER_Pos8dBm;
    }
    if (dbm >= 4) {
        return RADIO_TXPOWER_TXPOWER_Pos4dBm;
    }
    if (dbm >= 0) {
        return RADIO_TXPOWER_TXPOWER_0dBm;
    }
    if (dbm >= -4) {
        return RADIO_TXPOWER_TXPOWER_Neg4dBm;
    }
    if (dbm >= -8) {
        return RADIO_TXPOWER_TXPOWER_Neg8dBm;
    }
    if (dbm >= -12) {
        return RADIO_TXPOWER_TXPOWER_Neg12dBm;
    }
    if (dbm >= -20) {
        return RADIO_TXPOWER_TXPOWER_Neg20dBm;
    }
    return RADIO_TXPOWER_TXPOWER_Neg40dBm;
}

static void radio_disable_sync(void)
{
    NRF_RADIO->INTENCLR = 0xFFFFFFFFUL;
    NRF_RADIO->SHORTS = 0U;
    if (NRF_RADIO->STATE != RADIO_STATE_STATE_Disabled) {
        NRF_RADIO->EVENTS_DISABLED = 0U;
        NRF_RADIO->TASKS_DISABLE = 1U;
        uint32_t guard = 20000U;
        while (NRF_RADIO->EVENTS_DISABLED == 0U && guard-- > 0U) {
            /* Busy-wait (< 10 us on nRF52840) */
        }
    }
    NRF_RADIO->EVENTS_END = 0U;
    NRF_RADIO->EVENTS_READY = 0U;
    NRF_RADIO->EVENTS_DISABLED = 0U;
    NVIC_ClearPendingIRQ(RADIO_IRQn);
}

static void radio_apply_base_registers(const casambi_radio_config_t *cfg)
{
    uint32_t u0 = ((uint32_t)cfg->uuid[0])
                | ((uint32_t)cfg->uuid[1] << 8)
                | ((uint32_t)cfg->uuid[2] << 16)
                | ((uint32_t)cfg->uuid[3] << 24);

    NRF_RADIO->POWER = 1U;
    radio_disable_sync();

    NRF_RADIO->BASE0 = (u0 << 8) & 0xFFFFFFFFUL;
    NRF_RADIO->PREFIX0 = (uint32_t)cfg->uuid[0];
    NRF_RADIO->BASE1 = BLE_ADV_BASE1;
    NRF_RADIO->PREFIX1 = BLE_ADV_PREFIX1;

    NRF_RADIO->PCNF1 = CASAMBI_PCNF1;
    NRF_RADIO->CRCCNF = CASAMBI_CRCCNF;
    NRF_RADIO->CRCPOLY = CASAMBI_CRCPOLY;
    NRF_RADIO->CRCINIT = CASAMBI_CRCINIT;
    NRF_RADIO->TXADDRESS = 0UL;
    NRF_RADIO->TXPOWER = map_tx_power(cfg->tx_power);
}

static void radio_start_rx_slot(uint8_t idx)
{
    const radio_slot_t *slot = &g_slots[idx];

    radio_disable_sync();

    NRF_RADIO->MODE = slot->mode;
    NRF_RADIO->PCNF0 = (slot->mode > 4U) ? CASAMBI_PCNF0_CODED : CASAMBI_PCNF0_STANDARD;
    NRF_RADIO->FREQUENCY = slot->freq_offset;
    NRF_RADIO->DATAWHITEIV = slot->white_iv;
    NRF_RADIO->RXADDRESSES = slot->rxaddresses;

    g_active_dma = 0U;
    NRF_RADIO->PACKETPTR = (uint32_t)&g_dma_rx[g_active_dma][0];

    NRF_RADIO->EVENTS_END = 0U;
    NRF_RADIO->EVENTS_RSSIEND = 0U;
    NRF_RADIO->SHORTS = RADIO_SHORTS_READY_START_Msk | RADIO_SHORTS_ADDRESS_RSSISTART_Msk;
    NRF_RADIO->INTENSET = RADIO_INTENSET_END_Msk;

    NRF_RADIO->TASKS_RXEN = 1U;
}

static void casambi_radio_isr(const void *arg)
{
    ARG_UNUSED(arg);

    if (NRF_RADIO->EVENTS_END == 0U) {
        return;
    }
    NRF_RADIO->EVENTS_END = 0U;

    if (!g_running || g_tx_active) {
        return;
    }

    uint8_t done_buf = g_active_dma;
    uint8_t next_buf = (uint8_t)(done_buf ^ 1U);
    uint8_t crc_ok = (uint8_t)(NRF_RADIO->CRCSTATUS & RADIO_CRCSTATUS_CRCSTATUS_Msk);
    uint8_t rxmatch = (uint8_t)(NRF_RADIO->RXMATCH & 0x07U);
    int8_t rssi_dbm = (int8_t)(-(int32_t)(NRF_RADIO->RSSISAMPLE & 0x7FU));
    uint32_t ts_us = (uint32_t)k_cyc_to_us_floor32(k_cycle_get_32());
    uint8_t freq_offset = g_slots[g_slot_idx].freq_offset;

    /* Immediately arm next RX into the alternate DMA buffer before copying */
    g_active_dma = next_buf;
    NRF_RADIO->PACKETPTR = (uint32_t)&g_dma_rx[next_buf][0];
    NRF_RADIO->TASKS_START = 1U;

    if (crc_ok == 0U) {
        g_stat_rx_crc_err++;
        return;
    }

    const uint8_t *pdu = g_dma_rx[done_buf];
    uint16_t payload_len = pdu[1];
    uint16_t total_len = (uint16_t)(payload_len + 2U);
    if (total_len > CASAMBI_MAX_PDU_LEN) {
        g_stat_rx_crc_err++;
        return;
    }

    uint32_t head = g_q_head;
    uint32_t next_head = (head + 1U) % CASAMBI_RX_QUEUE_DEPTH;
    if (next_head == g_q_tail) {
        g_stat_rx_dropped++;
        return;
    }

    casambi_rx_packet_t *slot = &g_rx_queue[head];
    slot->timestamp_us = ts_us;
    slot->freq_offset = freq_offset;
    slot->rssi_dbm = rssi_dbm;
    slot->rxmatch = rxmatch;
    slot->flags = 0x01U; /* crc_ok */
    slot->pdu_len = total_len;
    memcpy(slot->pdu, pdu, total_len);

    g_q_head = next_head;
    g_stat_rx_ok++;
}

void casambi_radio_init(void)
{
    start_hfclk();
    radio_disable_sync();

    IRQ_CONNECT(RADIO_IRQn, 1, casambi_radio_isr, NULL, 0);
    irq_enable(RADIO_IRQn);
}

bool casambi_radio_configure(const casambi_radio_config_t *cfg)
{
    if (cfg == NULL) {
        return false;
    }
    if (cfg->ch0_freq > 100U || cfg->ch1_freq > 100U) {
        return false;
    }
    if (cfg->radio_mode != 1U && cfg->radio_mode != 2U &&
        cfg->radio_mode != 3U && cfg->radio_mode != 5U && cfg->radio_mode != 6U) {
        return false;
    }

    unsigned int key = irq_lock();
    g_running = false;
    radio_disable_sync();

    g_cfg = *cfg;
    if (g_cfg.dwell_ms < 5U) {
        g_cfg.dwell_ms = 15U;
    }

    /* Build hop schedule: always ch0 + ch1; optionally BLE adv ch 37/38/39 */
    g_slot_count = 0U;
    g_slots[g_slot_count++] = (radio_slot_t){
        .freq_offset = g_cfg.ch0_freq,
        .white_iv = g_cfg.ch0_freq,
        .mode = g_cfg.radio_mode,
        .rxaddresses = 0x01UL,
        .is_ble_adv = false,
    };
    if (g_cfg.ch1_freq != g_cfg.ch0_freq) {
        g_slots[g_slot_count++] = (radio_slot_t){
            .freq_offset = g_cfg.ch1_freq,
            .white_iv = g_cfg.ch1_freq,
            .mode = g_cfg.radio_mode,
            .rxaddresses = 0x01UL,
            .is_ble_adv = false,
        };
    }
    if (g_cfg.flags & CFG_FLAG_BLE_ADV_RX) {
        g_slots[g_slot_count++] = (radio_slot_t){
            .freq_offset = 2U, .white_iv = 37U, .mode = 3U,
            .rxaddresses = (1UL << 4), .is_ble_adv = true,
        };
        g_slots[g_slot_count++] = (radio_slot_t){
            .freq_offset = 26U, .white_iv = 38U, .mode = 3U,
            .rxaddresses = (1UL << 4), .is_ble_adv = true,
        };
        g_slots[g_slot_count++] = (radio_slot_t){
            .freq_offset = 80U, .white_iv = 39U, .mode = 3U,
            .rxaddresses = (1UL << 4), .is_ble_adv = true,
        };
    }

    g_slot_idx = 0U;
    g_q_head = 0U;
    g_q_tail = 0U;

    radio_apply_base_registers(&g_cfg);
    g_running = true;
    g_last_hop_ms = k_uptime_get();
    radio_start_rx_slot(g_slot_idx);
    irq_unlock(key);

    return true;
}

void casambi_radio_stop(void)
{
    unsigned int key = irq_lock();
    g_running = false;
    radio_disable_sync();
    irq_unlock(key);
}

bool casambi_radio_is_running(void)
{
    return g_running;
}

void casambi_radio_hop_tick(void)
{
    if (!g_running || g_tx_active || g_slot_count <= 1U) {
        return;
    }

    int64_t now = k_uptime_get();
    if ((now - g_last_hop_ms) < (int64_t)g_cfg.dwell_ms) {
        return;
    }
    g_last_hop_ms = now;

    unsigned int key = irq_lock();
    if (g_running && !g_tx_active) {
        g_slot_idx = (uint8_t)((g_slot_idx + 1U) % g_slot_count);
        radio_start_rx_slot(g_slot_idx);
    }
    irq_unlock(key);
}

bool casambi_radio_pop_rx(casambi_rx_packet_t *out)
{
    if (out == NULL || g_q_tail == g_q_head) {
        return false;
    }

    uint32_t tail = g_q_tail;
    *out = g_rx_queue[tail];
    g_q_tail = (tail + 1U) % CASAMBI_RX_QUEUE_DEPTH;
    return true;
}

static bool transmit_once_on_freq(uint8_t freq_offset, const uint8_t *pdu, size_t pdu_len)
{
    memcpy(g_dma_tx, pdu, pdu_len);

    radio_disable_sync();

    NRF_RADIO->MODE = g_cfg.radio_mode;
    NRF_RADIO->PCNF0 = (g_cfg.radio_mode > 4U) ? CASAMBI_PCNF0_CODED : CASAMBI_PCNF0_STANDARD;
    NRF_RADIO->FREQUENCY = freq_offset;
    NRF_RADIO->DATAWHITEIV = freq_offset;
    NRF_RADIO->TXADDRESS = 0UL;
    NRF_RADIO->TXPOWER = map_tx_power(g_cfg.tx_power);
    NRF_RADIO->PACKETPTR = (uint32_t)g_dma_tx;

    NRF_RADIO->EVENTS_DISABLED = 0U;
    NRF_RADIO->SHORTS = RADIO_SHORTS_READY_START_Msk | RADIO_SHORTS_END_DISABLE_Msk;
    NRF_RADIO->TASKS_TXEN = 1U;

    /* 224B @ 2Mbit takes ~1 ms; @ 125Kbit Coded PHY takes ~15 ms. */
    int64_t deadline = k_uptime_get() + 30;
    while (NRF_RADIO->EVENTS_DISABLED == 0U && k_uptime_get() < deadline) {
        /* Poll until hardware finishes TX and auto-disables */
    }
    bool ok = (NRF_RADIO->EVENTS_DISABLED != 0U);
    if (!ok) {
        radio_disable_sync();
    }
    NRF_RADIO->EVENTS_DISABLED = 0U;
    NRF_RADIO->SHORTS = 0U;
    return ok;
}

uint8_t casambi_radio_tx_frame(uint8_t channel_mask, uint8_t repeat_count,
                               uint16_t repeat_interval_ms,
                               const uint8_t *pdu, size_t pdu_len,
                               uint8_t *tx_count_out)
{
    if (tx_count_out != NULL) {
        *tx_count_out = 0U;
    }
    if (!g_running) {
        return STATUS_ERR_NOT_READY;
    }
    if ((g_cfg.flags & CFG_FLAG_ENABLE_TX) == 0U) {
        return STATUS_ERR_TX_DISABLED;
    }
    if (pdu == NULL || pdu_len < 16U || pdu_len > CASAMBI_MAX_PDU_LEN ||
        (size_t)pdu[1] + 2U != pdu_len) {
        return STATUS_ERR_INVALID;
    }
    if (repeat_count == 0U) {
        repeat_count = 1U;
    } else if (repeat_count > 10U) {
        repeat_count = 10U;
    }
    if (channel_mask == 0U) {
        channel_mask = 0x03U;
    }

    uint8_t freqs[2];
    uint8_t freq_cnt = 0U;
    if (channel_mask & 0x01U) {
        freqs[freq_cnt++] = g_cfg.ch0_freq;
    }
    if ((channel_mask & 0x02U) && (freq_cnt == 0U || g_cfg.ch1_freq != g_cfg.ch0_freq)) {
        freqs[freq_cnt++] = g_cfg.ch1_freq;
    }

    uint8_t sent = 0U;
    for (uint8_t rep = 0U; rep < repeat_count; rep++) {
        for (uint8_t c = 0U; c < freq_cnt; c++) {
            /* Mask only RADIO_IRQn during TX so USB CDC ACM interrupts stay serviced. */
            irq_disable(RADIO_IRQn);
            g_tx_active = true;
            bool ok = transmit_once_on_freq(freqs[c], pdu, pdu_len);
            g_tx_active = false;
            if (g_running) {
                radio_start_rx_slot(g_slot_idx);
            }
            irq_enable(RADIO_IRQn);

            if (ok) {
                sent++;
                g_stat_tx_ok++;
            } else {
                g_stat_tx_err++;
            }
        }
        if ((rep + 1U) < repeat_count && repeat_interval_ms > 0U) {
            k_msleep(repeat_interval_ms);
        }
    }

    if (tx_count_out != NULL) {
        *tx_count_out = sent;
    }
    return (sent > 0U) ? STATUS_OK : STATUS_ERR_BUSY;
}

void casambi_radio_get_stats(casambi_radio_stats_t *out)
{
    if (out == NULL) {
        return;
    }
    out->rx_ok = g_stat_rx_ok;
    out->rx_crc_err = g_stat_rx_crc_err;
    out->rx_dropped = g_stat_rx_dropped;
    out->tx_ok = g_stat_tx_ok;
    out->tx_err = g_stat_tx_err;
}
