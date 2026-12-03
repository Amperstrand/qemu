/*
 * MMCS fork qtest (GPS lane, 2026-12-03): the GPS receiver SCIF model
 * contract (hw/sh4/mmcs-gps.c) -- the channel at 0xFFE4A000 (ledger
 * S256), env MMCS_GPS=1.
 *
 * The contract (lane report 2026-12-03-gps-scif-model.md):
 *   - power-on SCIF defaults: SCSMR 0, SCBRR 0xff, SCSCR 0, SCFSR 0x60
 *     (TEND|TDFE), SCFCR/SCFDR/SCSPTR/SCLSR/SCEFR 0
 *   - mmcs_gps_frame bytes reach SCFRDR in order; SCFSR.DR/RDF and
 *     SCFDR's RX count track the queue live; SCFCR.RTRG moves RDF;
 *     RDF/DR are live status (a W1C write-back does not lose data)
 *   - the receiver gate: bytes wait in the ring while SCSCR.RE is clear
 *   - the ring is bounded: overflow is dropped and reported, the
 *     surviving prefix is delivered intact, SCLSR.ORER latches
 *   - SCFTDR writes are accepted (TX sink); SCFCR.LOOP loops TX to RX
 *   - the named "rxi" GPIO follows data + SCSCR.RIE: asserted while
 *     data is pending and RIE is set, dropped when drained or RIE is
 *     cleared, asserted by an SCSCR write that enables RIE with data
 *     already pending
 *   - default off: without MMCS_GPS no mmcs-gps object or region
 *     exists and the HMP verb reports the unarmed state
 */
#include "qemu/osdep.h"
#include "libqtest-single.h"

#define GPS     0xFFE4A000
#define RING    4096

#define SCSMR   0x00
#define SCBRR   0x04
#define SCSCR   0x08
#define SCFTDR  0x0c
#define SCFSR   0x10
#define SCFRDR  0x14
#define SCFCR   0x18
#define SCFDR   0x1c
#define SCSPTR  0x20
#define SCLSR   0x24
#define SCEFR   0x28

#define SCR_RE  0x0010
#define SCR_TE  0x0020
#define SCR_RIE 0x0040

#define FSR_DR  0x0001
#define FSR_RDF 0x0002
#define FSR_TDFE 0x0020
#define FSR_TEND 0x0040

#define FCR_LOOP  0x0001
#define FCR_RFRST 0x0002
#define FCR_RTRG8 (2u << 7)

static uint16_t r16(uint64_t off)
{
    return qtest_readw(global_qtest, GPS + off);
}

static void w16(uint64_t off, uint16_t v)
{
    qtest_writew(global_qtest, GPS + off, v);
}

static uint8_t popb(void)
{
    return qtest_readb(global_qtest, GPS + SCFRDR);
}

/* the space-separated hex goes in as one quoted HMP string argument */
static char *feed(const char *hex)
{
    return qtest_hmp(global_qtest, "mmcs_gps_frame \"%s\"", hex);
}

static char *hex_of(const uint8_t *b, size_t n)
{
    GString *s = g_string_new("");
    size_t i;

    for (i = 0; i < n; i++) {
        g_string_append_printf(s, "%s%02x", i ? " " : "", b[i]);
    }
    return g_string_free(s, false);
}

static void start_gps(const char *armed)
{
    g_setenv("MMCS_GPS", armed, true);
    g_setenv("MMCS_GPS_EVT", "0", true);
    qtest_start("-machine mmcs");
}

/* the device's canonical QOM path, from the "info qom-tree" listing */
static gchar *gps_find_dev(void)
{
    g_autofree char *out = qtest_hmp(global_qtest, "info qom-tree /machine");
    gchar **lines = g_strsplit(out, "\n", 0);
    gchar *names[64];
    gchar *found = NULL;
    int depth = 0;
    int i, j;

    memset(names, 0, sizeof(names));
    for (i = 0; lines[i] && !found; i++) {
        const char *p = lines[i];
        char name[128], type[128];
        GString *path;
        int ind = 0, level;

        while (*p == ' ') {
            p++;
            ind++;
        }
        if (ind == 0 || sscanf(p, "%127s (%127[^)])", name, type) != 2) {
            continue;
        }
        g_assert_cmpint(ind % 2, ==, 0);
        level = ind / 2;
        g_assert_cmpint(level, <=, depth + 1);
        if (name[0] == '/') {
            memmove(name, name + 1, strlen(name));
        }
        g_free(names[level - 1]);
        names[level - 1] = g_strdup(name);
        depth = level;

        path = g_string_new("/machine");
        for (j = 0; j < depth; j++) {
            g_string_append_printf(path, "/%s", names[j]);
        }
        if (g_str_equal(type, "mmcs-gps")) {
            found = g_string_free(path, false);
        } else {
            g_string_free(path, true);
        }
    }
    for (j = 0; j < depth; j++) {
        g_free(names[j]);
    }
    g_strfreev(lines);
    return found;
}

static void test_reset_defaults(void)
{
    start_gps("1");
    g_assert_cmpuint(r16(SCSMR), ==, 0);
    g_assert_cmpuint(r16(SCBRR), ==, 0xff);
    g_assert_cmpuint(r16(SCSCR), ==, 0);
    g_assert_cmpuint(r16(SCFSR), ==, FSR_TDFE | FSR_TEND);
    g_assert_cmpuint(r16(SCFCR), ==, 0);
    g_assert_cmpuint(r16(SCFDR), ==, 0);
    g_assert_cmpuint(r16(SCSPTR), ==, 0);
    g_assert_cmpuint(r16(SCLSR), ==, 0);
    g_assert_cmpuint(r16(SCEFR), ==, 0);
    g_assert_cmpuint(popb(), ==, 0);

    /* armed: the device and its 0x30 window exist */
    g_autofree gchar *path = gps_find_dev();
    g_autofree char *mtree = qtest_hmp(global_qtest, "info mtree");
    g_assert_nonnull(path);
    g_assert_nonnull(strstr(mtree, "mmcs-gps"));
    qtest_end();
}

static void test_rx_order(void)
{
    static const uint8_t nmea[] = "$GPGGA,123519,4807.038,N,01131.000,E,1,08,"
        "0.9,545.4,M,47.0,M,,*47\r\n";
    unsigned n = sizeof(nmea) - 1;
    unsigned i;

    start_gps("1");
    w16(SCSCR, SCR_RE);
    g_autofree char *hex = hex_of(nmea, n);
    g_autofree char *r = feed(hex);
    g_assert_nonnull(strstr(r, "queued"));
    g_assert_nonnull(strstr(r, "0 B dropped"));
    /* 16 in the FIFO, the rest behind it in the ring */
    g_assert_cmpuint(r16(SCFDR) & 0x1f, ==, 16);
    g_assert_cmpuint(r16(SCFSR) & (FSR_DR | FSR_RDF), ==, FSR_DR | FSR_RDF);
    for (i = 0; i < n; i++) {
        g_assert_cmpuint(popb(), ==, nmea[i]);
        g_assert_cmpuint(r16(SCFDR) & 0x1f, ==, MIN(n - i - 1, 16u));
    }
    g_assert_cmpuint(r16(SCFDR), ==, 0);
    g_assert_cmpuint(r16(SCFSR) & (FSR_DR | FSR_RDF), ==, 0);
    g_assert_cmpuint(popb(), ==, 0);
    qtest_end();
}

static void test_status_tracks_queue(void)
{
    uint16_t fsr;

    start_gps("1");
    w16(SCSCR, SCR_RE);
    feed("01 02 03");
    g_assert_cmpuint(r16(SCFDR), ==, 3);
    g_assert_cmpuint(r16(SCFSR) & 0x0f, ==, FSR_DR | FSR_RDF);
    g_assert_cmpuint(popb(), ==, 0x01);
    g_assert_cmpuint(r16(SCFDR), ==, 2);
    g_assert_cmpuint(r16(SCFSR) & 0x0f, ==, FSR_DR | FSR_RDF);

    /* RDF/DR are live: a write-back of the read value (the W1C ack)
     * re-asserts while data remains and loses nothing */
    fsr = r16(SCFSR);
    w16(SCFSR, fsr);
    g_assert_cmpuint(r16(SCFDR), ==, 2);
    g_assert_cmpuint(r16(SCFSR) & 0x0f, ==, FSR_DR | FSR_RDF);

    g_assert_cmpuint(popb(), ==, 0x02);
    g_assert_cmpuint(popb(), ==, 0x03);
    g_assert_cmpuint(r16(SCFDR), ==, 0);
    g_assert_cmpuint(r16(SCFSR) & 0x0f, ==, 0);
    g_assert_cmpuint(popb(), ==, 0);
    qtest_end();
}

static void test_trigger_rtrg(void)
{
    start_gps("1");
    w16(SCSCR, SCR_RE);
    w16(SCFCR, FCR_RTRG8);
    g_assert_cmpuint(r16(SCFCR), ==, FCR_RTRG8);

    feed("01 02 03 04");
    g_assert_cmpuint(r16(SCFDR), ==, 4);
    g_assert_cmpuint(r16(SCFSR) & 0x0f, ==, FSR_DR);      /* below trigger */
    feed("05 06 07 08");
    g_assert_cmpuint(r16(SCFDR), ==, 8);
    g_assert_cmpuint(r16(SCFSR) & 0x0f, ==, FSR_DR | FSR_RDF);

    g_assert_cmpuint(popb(), ==, 0x01);
    g_assert_cmpuint(r16(SCFDR), ==, 7);
    g_assert_cmpuint(r16(SCFSR) & 0x0f, ==, FSR_DR);      /* fell below */
    g_assert_cmpuint(popb(), ==, 0x02);
    g_assert_cmpuint(popb(), ==, 0x03);
    g_assert_cmpuint(popb(), ==, 0x04);
    g_assert_cmpuint(popb(), ==, 0x05);
    g_assert_cmpuint(popb(), ==, 0x06);
    g_assert_cmpuint(popb(), ==, 0x07);
    g_assert_cmpuint(popb(), ==, 0x08);
    g_assert_cmpuint(r16(SCFSR) & 0x0f, ==, 0);

    /* RFRST discards the FIFO; the self-clearing bit reads 0 */
    feed("aa bb");
    g_assert_cmpuint(r16(SCFDR), ==, 2);
    w16(SCFCR, FCR_RTRG8 | FCR_RFRST);
    g_assert_cmpuint(r16(SCFDR), ==, 0);
    g_assert_cmpuint(r16(SCFCR), ==, FCR_RTRG8);
    g_assert_cmpuint(popb(), ==, 0);
    qtest_end();
}

static void test_rx_gated_by_re(void)
{
    start_gps("1");
    feed("11 22");
    g_assert_cmpuint(r16(SCFDR), ==, 0);
    g_assert_cmpuint(r16(SCFSR) & 0x0f, ==, 0);
    qtest_clock_step(global_qtest, 10000000);     /* 10 ms of pumping */
    g_assert_cmpuint(r16(SCFDR), ==, 0);          /* still gated */
    w16(SCSCR, SCR_RE);
    g_assert_cmpuint(r16(SCFDR), ==, 2);
    g_assert_cmpuint(r16(SCFSR) & 0x0f, ==, FSR_DR | FSR_RDF);
    g_assert_cmpuint(popb(), ==, 0x11);
    g_assert_cmpuint(popb(), ==, 0x22);
    qtest_end();
}

static void test_overflow_bounded(void)
{
    /* 256 B per call: the monitor's 1024-byte argument buffer caps a
     * space-separated hex frame at ~340 B */
    uint8_t blk[256];
    char *r = NULL;
    int k, i;

    start_gps("1");                    /* RE off: the ring is the bound */
    for (k = 0; k < RING / sizeof(blk) + 1; k++) {
        memset(blk, k, sizeof(blk));
        g_autofree char *hex = hex_of(blk, sizeof(blk));
        g_free(r);
        r = feed(hex);
    }
    /* 16 x 256 fill the ring exactly; the 17th frame is dropped whole */
    g_assert_nonnull(strstr(r, "0 B queued, 256 B dropped"));
    g_assert_nonnull(strstr(r, "rcnt=4096"));
    g_assert_cmpuint(r16(SCLSR), ==, 1);          /* ORER latched */

    w16(SCSCR, SCR_RE);
    for (i = 0; i < RING; i++) {
        g_assert_cmpuint(popb(), ==, i / sizeof(blk));
    }
    g_assert_cmpuint(r16(SCFDR), ==, 0);
    g_assert_cmpuint(popb(), ==, 0);
    w16(SCLSR, 1);                                /* W1C */
    g_assert_cmpuint(r16(SCLSR), ==, 0);
    g_free(r);
    qtest_end();
}

static void test_tx_sink(void)
{
    uint32_t v;

    start_gps("1");
    w16(SCSMR, 0x0029);                           /* stored */
    qtest_writeb(global_qtest, GPS + SCFTDR, 0x24);
    qtest_writeb(global_qtest, GPS + SCFTDR, 0x47);
    g_assert_cmpuint(r16(SCSMR), ==, 0x0029);
    g_assert_cmpuint(qtest_readb(global_qtest, GPS + SCFTDR), ==, 0);
    /* the reset value TEND|TDFE; W1C sticks while TE is clear */
    g_assert_cmpuint(r16(SCFSR) & (FSR_TDFE | FSR_TEND), ==,
                     FSR_TDFE | FSR_TEND);
    w16(SCFSR, FSR_TDFE);
    g_assert_cmpuint(r16(SCFSR) & (FSR_TDFE | FSR_TEND), ==, FSR_TEND);

    w16(SCSCR, SCR_TE | SCR_RE);
    g_assert_cmpuint(r16(SCFSR) & (FSR_TDFE | FSR_TEND), ==,
                     FSR_TDFE | FSR_TEND);
    qtest_writeb(global_qtest, GPS + SCFTDR, 0x50);
    g_assert_cmpuint(r16(SCFSR) & (FSR_TDFE | FSR_TEND), ==,
                     FSR_TDFE | FSR_TEND);        /* TX sink: always empty */
    g_assert_cmpuint(r16(SCFDR) & 0x1f00, ==, 0);
    g_assert_cmpuint(r16(SCFDR) & 0x1f, ==, 0);   /* no loopback */

    /* the kernel ISR's 32-bit RMW of +0 (nk.exe 0x9080c21c) is inert */
    v = qtest_readl(global_qtest, GPS + SCSMR);
    qtest_writel(global_qtest, GPS + SCSMR, v & 0xfffdffff);
    g_assert_cmpuint(r16(SCSMR), ==, 0x0029);
    qtest_end();
}

static void test_tx_loopback(void)
{
    start_gps("1");
    w16(SCSCR, SCR_TE | SCR_RE);
    w16(SCFCR, FCR_LOOP);
    qtest_writeb(global_qtest, GPS + SCFTDR, 0x5a);
    g_assert_cmpuint(r16(SCFDR), ==, 1);
    g_assert_cmpuint(popb(), ==, 0x5a);
    g_assert_cmpuint(r16(SCFDR), ==, 0);
    qtest_end();
}

static void test_irq_follows_riie(void)
{
    start_gps("1");
    g_autofree gchar *path = gps_find_dev();
    g_assert_nonnull(path);
    qtest_irq_intercept_out_named(global_qtest, path, "rxi");

    w16(SCSCR, SCR_RE);
    feed("01 02 03 04");
    g_assert_false(get_irq(0));                   /* RIE off: quiet */
    w16(SCSCR, SCR_RE | SCR_RIE);
    g_assert_true(get_irq(0));                    /* pending data + RIE */
    popb();
    popb();
    popb();
    popb();
    g_assert_false(get_irq(0));                   /* drained */
    feed("05 06");
    g_assert_true(get_irq(0));
    w16(SCSCR, SCR_RE);
    g_assert_false(get_irq(0));                   /* RIE cleared */
    feed("07");
    g_assert_false(get_irq(0));                   /* data, RIE off */
    w16(SCSCR, SCR_RE | SCR_RIE);
    g_assert_true(get_irq(0));                    /* enable with data pending */
    w16(SCFCR, FCR_RFRST);
    g_assert_false(get_irq(0));                   /* FIFO reset drops it */
    qtest_end();
}

static void test_default_off(void)
{
    start_gps("0");
    /* no object, no address-space region, verb reports unarmed */
    g_autofree gchar *path = gps_find_dev();
    g_autofree char *mtree = qtest_hmp(global_qtest, "info mtree");
    g_assert_null(path);
    g_assert_null(strstr(mtree, "mmcs-gps"));
    g_autofree char *r = feed("24 47");
    g_assert_nonnull(strstr(r, "not armed"));
    qtest_end();
}

int main(int argc, char *argv[])
{
    g_test_init(&argc, &argv, NULL);
    qtest_add_func("/mmcs/gps/reset-defaults", test_reset_defaults);
    qtest_add_func("/mmcs/gps/rx-order", test_rx_order);
    qtest_add_func("/mmcs/gps/status-tracks-queue", test_status_tracks_queue);
    qtest_add_func("/mmcs/gps/trigger-rtrg", test_trigger_rtrg);
    qtest_add_func("/mmcs/gps/rx-gated-by-re", test_rx_gated_by_re);
    qtest_add_func("/mmcs/gps/overflow-bounded", test_overflow_bounded);
    qtest_add_func("/mmcs/gps/tx-sink", test_tx_sink);
    qtest_add_func("/mmcs/gps/tx-loopback", test_tx_loopback);
    qtest_add_func("/mmcs/gps/irq-follows-riie", test_irq_follows_riie);
    qtest_add_func("/mmcs/gps/default-off", test_default_off);
    return g_test_run();
}
