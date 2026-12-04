/*
 * MMCS fork qtest (GPS lane, wave 2, 2026-12-03): the GPS receiver
 * block-UART model contract (hw/sh4/mmcs-gps.c) -- register words at
 * 0xFFE4A000, block RAM at 0xFFE4A400 (ledger S256/S260), env
 * MMCS_GPS=1.
 *
 * The contract (lane report 2026-12-03-gps-scif-model.md, wave 2):
 *   - power-on: every word 0 except +0x0c = 0x00010001 (bits 0-1 == 01,
 *     the GPSCreate wait; bit 16 = the receive gate) and +0x28 = the time
 *     base (0 at virtual time 0); the RAM is zero; the regions mmcs-gps
 *     (0x30 B) and mmcs-gps-ram (0x800 B) exist
 *   - +04/+08/+00 control bits/+10..+27/+2c..+2f are stored; bits 0-1
 *     and bit 16 of +0x0c are the device's (always set) under any write
 *     -- the host's bit-16 clear only releases the RX bank; +0x28 is a
 *     free-running 8180 Hz counter (bit 31 clear), writes bounce;
 *     8/16-bit accesses split of the 32-bit words
 *   - TX: +00 bit16 0->1 decodes the TX bank (u32 type | u8 0 | u8 xor |
 *     u16 len | payload @+8), holds the line, and self-clears on the
 *     virtual clock (nothing in software clears it)
 *   - RX: mmcs_gps_block lands header + payload in the RX bank at
 *     0xFFE4A400+0x400, sets +0x14 bit31 + the pending bit of its size
 *     (0x278 -> bit0, 0x240 -> bit1, 40 -> bit2, 32 -> bit5, else none --
 *     the bit GPSLib's receive wrapper of that size clears), raises irq
 *   - the guest consumes by clearing +0x14 bit31 (the IST), +0x0c bit16
 *     (the end of uart_recv_block) and the pending bit (the wrapper:
 *     GPSLib 0xc06cceb0 / 0xc06cd0c0 / 0xc06cd2dc); the line drops with
 *     bit31; +0x0c bit16 reads 1 again right after the guest's clear
 *   - a block landing while the bank is busy (the guest has not cleared
 *     +0x0c bit16, or the last block's pending bit is still up) is dropped
 *     and reported; the bank keeps the unconsumed block
 *   - long payloads stage through mmcs_gps_payload (0x278 = 632 B)
 *   - the injected EVT: one per rising edge with MMCS_GPS_EVT, none with
 *     0; MMCS_GPS_IRQGATE=1 requires +00 bit17
 *   - default off: without MMCS_GPS no object or region exists and the
 *     verbs report the unarmed state
 */
#include "qemu/osdep.h"
#include "qemu/bswap.h"
#include "libqtest-single.h"

#define GPS         0xFFE4A000
#define RAM         0xFFE4A400
#define BANK        0x400

#define CTRL_TXGO   0x00010000
#define CTRL_IEN    0x00020000
#define STAT_READY  0x00000001
#define STAT_RXV    0x00010000
#define FLAG_LANDED 0x80000000

#define ISR_ACK     0xfffdffff      /* nk.exe 0x9080c21c: clears +00 bit17 */

static uint32_t r32(uint64_t off)
{
    return qtest_readl(global_qtest, GPS + off);
}

static void w32(uint64_t off, uint32_t v)
{
    qtest_writel(global_qtest, GPS + off, v);
}

static char *block(const char *type, const char *hex)
{
    return qtest_hmp(global_qtest, "mmcs_gps_block %s \"%s\"", type, hex);
}

static char *block_staged(const char *type)
{
    return qtest_hmp(global_qtest, "mmcs_gps_block %s", type);
}

static char *payload(const char *hex)
{
    return qtest_hmp(global_qtest, "mmcs_gps_payload \"%s\"", hex);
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

static uint8_t xor_of(const uint8_t *b, size_t n)
{
    uint8_t x = 0;

    while (n--) {
        x ^= *b++;
    }
    return x;
}

static char *status(void)
{
    return qtest_hmp(global_qtest, "mmcs_gps_status");
}

static char *txlog(bool list)
{
    return qtest_hmp(global_qtest, list ? "mmcs_gps_tx list" : "mmcs_gps_tx");
}

static char *rxdump(bool staged)
{
    return qtest_hmp(global_qtest,
                     staged ? "mmcs_gps_rx staged" : "mmcs_gps_rx");
}

/* a block too long for one monitor argument (the 1024-byte buffer caps a
 * space-separated hex call at ~340 B): staged in 128-byte pieces */
static char *land_staged(const char *type, const uint8_t *pl, size_t n)
{
    size_t off;

    for (off = 0; off < n; off += 128) {
        g_autofree char *p = payload(hex_of(pl + off, MIN(n - off, 128)));

        g_assert_nonnull(strstr(p, " B staged"));
    }
    return block_staged(type);
}

/* uart_send_block (GPSLib 0xc06cd3ac) through the MMIO window: header,
 * payload, type, go. bad_csum writes the complement of the xor. */
static void send_block(uint32_t type, const uint8_t *pl, size_t n,
                       int bad_csum)
{
    uint8_t x = xor_of(pl, n);
    unsigned i;

    for (i = 0; i < n; i++) {
        qtest_writeb(global_qtest, RAM + 8 + i, pl[i]);
    }
    qtest_writel(global_qtest, RAM, type);
    qtest_writew(global_qtest, RAM + 4,
                 (uint16_t)(bad_csum ? (x ^ 0xff) : x) << 8);
    qtest_writew(global_qtest, RAM + 6, (uint16_t)n);
    w32(0x08, type);
    w32(0x00, CTRL_TXGO);
}

/* the guest side of a consumed block (GPSLib 0xc06cceb0 / 0xc06cd378 /
 * 0xc06cd0c0): ack +0x14 bit31, drop the size flag, release the bank */
static void consume(void)
{
    w32(0x14, r32(0x14) & ~FLAG_LANDED);
    w32(0x14, 0);
    w32(0x0c, r32(0x0c) & ~STAT_RXV);
    g_assert_cmpuint(r32(0x0c), ==, STAT_READY | STAT_RXV);
    g_assert_false(get_irq(0));
}

static void start_gps(const char *armed, const char *evt, const char *gate,
                      const char *extra)
{
    g_setenv("MMCS_GPS", armed, true);
    g_setenv("MMCS_GPS_EVT", evt, true);
    if (gate) {
        g_setenv("MMCS_GPS_IRQGATE", gate, true);
    } else {
        g_unsetenv("MMCS_GPS_IRQGATE");
    }
    qtest_start(extra);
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
    unsigned i;

    start_gps("1", "0", NULL, "-machine mmcs");
    for (i = 0; i < 0x30; i += 4) {
        g_assert_cmpuint(r32(i), ==, i == 0x0c ? STAT_READY | STAT_RXV : 0);
    }
    g_assert_cmpuint(qtest_readw(global_qtest, GPS + 0x0c), ==, STAT_READY);
    g_assert_cmpuint(qtest_readw(global_qtest, GPS + 0x0e), ==, 1);
    g_assert_cmpuint(qtest_readb(global_qtest, GPS + 0x0c), ==, 1);
    g_assert_cmpuint(qtest_readb(global_qtest, GPS + 0x0d), ==, 0);
    g_assert_cmpuint(qtest_readb(global_qtest, GPS + 0x0e), ==, 1);
    g_assert_cmpuint(qtest_readb(global_qtest, GPS + 0x0f), ==, 0);
    /* +0x28 is the time base: 0 while the qtest clock has not moved */
    g_assert_cmpuint(r32(0x28), ==, 0);
    qtest_clock_step(global_qtest, 1000 * 1000 * 1000);
    g_assert_cmpuint(r32(0x28), ==, 8180);
    for (i = 0; i < 0x800; i += 4) {
        g_assert_cmpuint(qtest_readl(global_qtest, RAM + i), ==, 0);
    }

    /* armed: the device, its 0x30 register window and its 0x800 RAM */
    g_autofree gchar *path = gps_find_dev();
    g_autofree char *mtree = qtest_hmp(global_qtest, "info mtree");
    g_assert_nonnull(path);
    g_assert_nonnull(strstr(mtree, "mmcs-gps"));
    g_assert_nonnull(strstr(mtree, "ffe4a000-00000000ffe4a02f"));
    g_assert_nonnull(strstr(mtree, "mmcs-gps-ram"));
    g_assert_nonnull(strstr(mtree, "ffe4a400-00000000ffe4abff"));
    qtest_end();
}

static void test_control_words(void)
{
    uint32_t v;

    start_gps("1", "0", NULL, "-machine mmcs");
    w32(0x04, 0xa5a50000);                       /* GPSLib's magic */
    g_assert_cmpuint(r32(0x04), ==, 0xa5a50000);
    w32(0x08, 0x12340002);                       /* TX type = low 16 bits */
    g_assert_cmpuint(r32(0x08), ==, 0x12340002);
    w32(0x10, 0x5a5a);                           /* kernel-only word */
    g_assert_cmpuint(r32(0x10), ==, 0x5a5a);
    w32(0x10, r32(0x10) & ~2u);                  /* nk.exe 0x9080c244 */
    g_assert_cmpuint(r32(0x10), ==, 0x5a58);
    w32(0x2c, 0xdeadbeef);
    g_assert_cmpuint(r32(0x2c), ==, 0xdeadbeef);

    /* +00: bit17 (the kernel's) and bit26 (GPSLib 0xc06cd018) coexist */
    w32(0x00, CTRL_IEN | (1u << 26));
    g_assert_cmpuint(r32(0x00), ==, CTRL_IEN | (1u << 26));
    v = r32(0x00);
    w32(0x00, v & ISR_ACK);                      /* the channel ISR */
    g_assert_cmpuint(r32(0x00), ==, 1u << 26);
    w32(0x00, 0);

    /* +0x0c bits 0-1 and bit 16 are the device's: set under any write
     * (0xc06cd0e0, the gate of every receive, must read 1 again after
     * the host's own 0xc06cd0c0(0)); the other bits are stored */
    w32(0x0c, 0xfffffffc);
    g_assert_cmpuint(r32(0x0c), ==, 0xfffffffd);
    w32(0x0c, 0);
    g_assert_cmpuint(r32(0x0c), ==, STAT_READY | STAT_RXV);
    w32(0x0c, (r32(0x0c) & ~0x00400004u) | 0x00400000u);
    g_assert_cmpuint(r32(0x0c), ==, STAT_READY | STAT_RXV | 0x00400000u);
    w32(0x0c, 0);

    /* 8/16-bit accesses split of the words: a 16-bit access at +0x0e is
     * GPSLib's 0xc06cd0c0 (bit 16) in halfword form */
    qtest_writew(global_qtest, GPS + 0x0e, 0x0001);
    g_assert_cmpuint(r32(0x0c), ==, STAT_READY | STAT_RXV);
    qtest_writew(global_qtest, GPS + 0x0e, 0x0000);
    g_assert_cmpuint(r32(0x0c), ==, STAT_READY | STAT_RXV);
    g_assert_cmpuint(qtest_readw(global_qtest, GPS + 0x0e), ==, 1);
    qtest_writeb(global_qtest, GPS + 0x0e, 0);
    g_assert_cmpuint(r32(0x0c), ==, STAT_READY | STAT_RXV);
    g_assert_cmpuint(qtest_readb(global_qtest, GPS + 0x0e), ==, 1);
    g_assert_cmpuint(qtest_readb(global_qtest, GPS + 0x0f), ==, 0);

    /* +0x28 is the counter, not a cell: a write bounces as the count */
    w32(0x28, 0xdeadbeef);
    g_assert_cmpuint(r32(0x28), ==, 0);
    qtest_clock_step(global_qtest, 1000 * 1000 * 1000);
    g_assert_cmpuint(r32(0x28), ==, 8180);
    qtest_end();
}

static void test_tx_block(void)
{
    static const uint8_t pl[8] = { 0x10, 0x20, 0x30, 0x40, 0x50, 0x60,
                                   0x70, 0x80 };
    unsigned i;

    start_gps("1", "0", NULL, "-machine mmcs");
    g_autofree gchar *path = gps_find_dev();
    g_assert_nonnull(path);
    qtest_irq_intercept_out_named(global_qtest, path, "irq");
    g_assert_false(get_irq(0));

    /* uart_send_block (GPSLib 0xc06cd3ac): header, payload, then go */
    qtest_writel(global_qtest, RAM, 2);
    qtest_writew(global_qtest, RAM + 4, (uint16_t)xor_of(pl, sizeof(pl)) << 8);
    qtest_writew(global_qtest, RAM + 6, sizeof(pl));
    for (i = 0; i < sizeof(pl); i++) {
        qtest_writeb(global_qtest, RAM + 8 + i, pl[i]);
    }
    w32(0x08, 2);
    g_assert_false(get_irq(0));
    w32(0x00, CTRL_TXGO);
    g_assert_true(get_irq(0));                   /* busy: line held */
    g_assert_cmpuint(r32(0x00) & CTRL_TXGO, ==, CTRL_TXGO);
    g_assert_cmpuint(r32(0x0c), ==, STAT_READY | STAT_RXV);  /* no RX state */
    g_assert_cmpuint(qtest_readl(global_qtest, RAM), ==, 2);

    /* the transmission completes: the busy bit self-clears */
    qtest_clock_step(global_qtest, 100000);      /* 100 us */
    g_assert_false(get_irq(0));
    g_assert_cmpuint(r32(0x00), ==, 0);
    g_assert_cmpuint(qtest_readl(global_qtest, RAM + 4) >> 16, ==,
                     sizeof(pl));                /* the bank is untouched */

    /* a write that leaves bit16 set is not a new go */
    w32(0x00, CTRL_TXGO);
    g_assert_true(get_irq(0));
    w32(0x00, CTRL_TXGO);
    g_assert_true(get_irq(0));
    qtest_clock_step(global_qtest, 100000);
    g_assert_false(get_irq(0));

    /* the kernel's ISR ack (+00 bit17 clear) while busy keeps the go */
    w32(0x00, CTRL_TXGO | CTRL_IEN);
    w32(0x00, r32(0x00) & ISR_ACK);
    g_assert_cmpuint(r32(0x00), ==, CTRL_TXGO);
    g_assert_true(get_irq(0));
    qtest_clock_step(global_qtest, 100000);
    g_assert_false(get_irq(0));
    qtest_end();
}

static void test_rx_block(void)
{
    uint8_t pl[32];
    unsigned i;

    for (i = 0; i < sizeof(pl); i++) {
        pl[i] = (uint8_t)(0x11 + 3 * i);
    }
    start_gps("1", "0", NULL, "-machine mmcs");
    g_autofree gchar *path = gps_find_dev();
    g_assert_nonnull(path);
    qtest_irq_intercept_out_named(global_qtest, path, "irq");

    g_autofree char *hex = hex_of(pl, sizeof(pl));
    g_autofree char *r = block("7", hex);
    g_assert_nonnull(strstr(r, "type=7 len=32 flag=0x20 -- landed"));
    g_assert_nonnull(strstr(r, "dropped=0"));

    /* +0x14 bit31 + the 32-byte flag; +0x0c bit16, still 01 in bits 0-1 */
    g_assert_cmpuint(r32(0x14), ==, FLAG_LANDED | 0x20);
    g_assert_cmpuint(r32(0x0c), ==, STAT_READY | STAT_RXV);
    g_assert_true(get_irq(0));

    /* the RX bank: u32 type | u8 0 | u8 xor | u16 len | payload */
    g_assert_cmpuint(qtest_readl(global_qtest, RAM + BANK), ==, 7);
    g_assert_cmpuint(qtest_readb(global_qtest, RAM + BANK + 4), ==, 0);
    g_assert_cmpuint(qtest_readb(global_qtest, RAM + BANK + 5), ==,
                     xor_of(pl, sizeof(pl)));
    g_assert_cmpuint(qtest_readw(global_qtest, RAM + BANK + 6), ==,
                     sizeof(pl));
    for (i = 0; i < sizeof(pl); i++) {
        g_assert_cmpuint(qtest_readb(global_qtest, RAM + BANK + 8 + i), ==,
                         pl[i]);
    }
    g_assert_cmpuint(qtest_readl(global_qtest, RAM + BANK + 8 + sizeof(pl)),
                     ==, 0);
    g_assert_cmpuint(qtest_readl(global_qtest, RAM), ==, 0);   /* TX bank */
    qtest_end();
}

static void test_rx_consume(void)
{
    static const uint8_t pl2[8] = { 0xde, 0xad, 0xbe, 0xef, 0x55, 0xaa,
                                    0x00, 0xff };

    start_gps("1", "0", NULL, "-machine mmcs");
    g_autofree gchar *path = gps_find_dev();
    qtest_irq_intercept_out_named(global_qtest, path, "irq");

    g_autofree char *r = block("1", "01 02 03 04 05 06 07 08");
    g_assert_nonnull(strstr(r, "landed"));
    g_assert_true(get_irq(0));

    /* the IST acks bit31: the line drops, the bank stays valid */
    w32(0x14, r32(0x14) & ~FLAG_LANDED);
    g_assert_false(get_irq(0));
    g_assert_cmpuint(r32(0x14), ==, 0);
    g_assert_cmpuint(r32(0x0c), ==, STAT_READY | STAT_RXV);
    g_autofree char *d = block("2", "11 11 11 11");
    g_assert_nonnull(strstr(d, "DROPPED (bank busy)"));
    g_assert_nonnull(strstr(d, "bank=held (the host has not cleared "
                               "+0c bit16)"));

    /* the receive's clear of +0c bit16 (0xc06cd0c0(0)) releases the
     * bank -- and the bit reads 1 again on the very next read */
    w32(0x0c, r32(0x0c) & ~STAT_RXV);
    g_assert_cmpuint(r32(0x0c), ==, STAT_READY | STAT_RXV);
    g_autofree char *hex2 = hex_of(pl2, sizeof(pl2));
    g_autofree char *r2 = block("9", hex2);
    g_assert_nonnull(strstr(r2, "type=9 len=8 flag=0 -- landed"));
    g_assert_nonnull(strstr(r2, "landed=2 dropped=1"));
    g_assert_cmpuint(r32(0x14), ==, FLAG_LANDED);      /* no size flag */
    g_assert_cmpuint(qtest_readl(global_qtest, RAM + BANK), ==, 9);
    g_assert_cmpuint(qtest_readw(global_qtest, RAM + BANK + 6), ==, 8);
    g_assert_cmpuint(qtest_readl(global_qtest, RAM + BANK + 8), ==,
                     0xefbeadde);                      /* LE */
    g_assert_true(get_irq(0));
    consume();
    g_assert_cmpuint(r32(0x14), ==, 0);

    /* lengths the hardware cannot carry are refused before the bank */
    g_autofree char *bad = block("3", "01 02 03");
    g_assert_nonnull(strstr(bad, "REFUSED"));
    g_autofree char *none = block("3", "");
    g_assert_nonnull(strstr(none, "no bytes"));
    g_autofree char *badhex = block("3", "zz");
    g_assert_nonnull(strstr(badhex, "bad hex"));
    g_assert_false(get_irq(0));
    qtest_end();
}

static void test_rx_size_flags(void)
{
    uint8_t pl[256];
    unsigned i;

    start_gps("1", "0", NULL, "-machine mmcs");
    g_autofree gchar *path = gps_find_dev();
    qtest_irq_intercept_out_named(global_qtest, path, "irq");

    /* 0x240 = 576 B: staged in two calls (the monitor's 1024-byte
     * argument buffer caps one space-separated hex call at ~340 B) */
    for (i = 0; i < sizeof(pl); i++) {
        pl[i] = (uint8_t)i;
    }
    g_autofree char *hex = hex_of(pl, sizeof(pl));
    g_autofree char *p1 = payload(hex);
    g_autofree char *p2 = payload(hex);
    g_autofree char *p3 = payload(hex_of(pl, 64));
    g_assert_nonnull(strstr(p1, "256 B staged (256 B total)"));
    g_assert_nonnull(strstr(p2, "256 B staged (512 B total)"));
    g_assert_nonnull(strstr(p3, "64 B staged (576 B total)"));
    g_autofree char *r = block_staged("0x11");
    g_assert_nonnull(strstr(r, "type=17 len=576 flag=0x2 -- landed"));
    g_assert_cmpuint(r32(0x14), ==, FLAG_LANDED | 0x2);
    g_assert_cmpuint(qtest_readl(global_qtest, RAM + BANK), ==, 17);
    g_assert_cmpuint(qtest_readw(global_qtest, RAM + BANK + 6), ==, 0x240);
    g_assert_cmpuint(qtest_readb(global_qtest, RAM + BANK + 5), ==, 0);
    g_assert_cmpuint(qtest_readb(global_qtest, RAM + BANK + 8 + 0x23f), ==,
                     0x3f);
    consume();

    /* the staging was consumed by the landing */
    g_autofree char *empty = block_staged("0x11");
    g_assert_nonnull(strstr(empty, "no bytes"));

    /* 0x278 = 632 B: 256 + 256 + 120 -> bit0 (recv 0xc06cd2dc, mov #-2) */
    g_autofree char *q1 = payload(hex);
    g_autofree char *q2 = payload(hex);
    g_autofree char *q3 = payload(hex_of(pl, 120));
    g_assert_nonnull(strstr(q3, "120 B staged (632 B total)"));
    g_autofree char *r2 = block_staged("0x22");
    g_assert_nonnull(strstr(r2, "type=34 len=632 flag=0x1 -- landed"));
    g_assert_cmpuint(r32(0x14), ==, FLAG_LANDED | 0x1);
    g_assert_cmpuint(qtest_readw(global_qtest, RAM + BANK + 6), ==, 0x278);
    g_assert_cmpuint(qtest_readb(global_qtest, RAM + BANK + 8 + 0x277), ==,
                     0x77);
    consume();

    /* 40 B -> bit2 (recv 0xc06cd10c, mov #-5), inline hex */
    g_autofree char *r3 = block("5", hex_of(pl, 40));
    g_assert_nonnull(strstr(r3, "type=5 len=40 flag=0x4 -- landed"));
    g_assert_cmpuint(r32(0x14), ==, FLAG_LANDED | 0x4);
    consume();

    /* 32 B -> bit5 (recv 0xc06cd378, mov #-33), inline hex */
    g_autofree char *r5 = block("5", hex_of(pl, 32));
    g_assert_nonnull(strstr(r5, "type=5 len=32 flag=0x20 -- landed"));
    g_assert_cmpuint(r32(0x14), ==, FLAG_LANDED | 0x20);
    consume();

    /* the staging bound: 0x3f8 = 1016 B accepted, then refused */
    for (i = 0; i < 3; i++) {
        g_autofree char *s = payload(hex);
        g_assert_nonnull(strstr(s, "staged"));
    }
    g_autofree char *s4 = payload(hex_of(pl, 248));
    g_autofree char *s5 = payload("01 02 03 04");
    g_assert_nonnull(strstr(s5, "staging full (1016 B staged, 4 B refused)"));
    g_autofree char *r4 = block_staged("6");
    g_assert_nonnull(strstr(r4, "type=6 len=1016 flag=0 -- landed"));
    g_assert_cmpuint(qtest_readw(global_qtest, RAM + BANK + 6), ==, 0x3f8);
    consume();
    qtest_end();
}

static void test_irq_inject(void)
{
    start_gps("1", "0xd60", NULL, "-machine mmcs -S");
    g_autofree gchar *path = gps_find_dev();
    qtest_irq_intercept_out_named(global_qtest, path, "irq");

    /* one injected EVT per rising edge: each landing, the TX go. The
     * paused machine never advances the TX timer, so the line stays up
     * after the go (its self-clear is test_tx_block's). */
    g_autofree char *r = block("1", "01 02 03 04");
    g_assert_nonnull(strstr(r, "irq=1 inj=1"));
    consume();
    g_autofree char *r2 = block("1", "01 02 03 04");
    g_assert_nonnull(strstr(r2, "irq=1 inj=2"));
    consume();
    w32(0x00, CTRL_TXGO);
    g_assert_true(get_irq(0));
    g_autofree char *r3 = block("1", "01 02 03 04");
    g_assert_nonnull(strstr(r3, "irq=1 inj=3"));   /* the go's edge only */
    w32(0x14, r32(0x14) & ~FLAG_LANDED);           /* line still TX-busy */
    g_assert_true(get_irq(0));
    w32(0x0c, r32(0x0c) & ~STAT_RXV);
    g_autofree char *r4 = block("2", "05 06 07 08");
    g_assert_nonnull(strstr(r4, "irq=1 inj=3"));
    qtest_end();
}

/* the "inj=" counter of an mmcs_gps_block reply */
static unsigned long inj_of(const char *reply)
{
    const char *p = strstr(reply, "inj=");

    g_assert_nonnull(p);
    return strtoul(p + 4, NULL, 10);
}

static void test_irq_reassert(void)
{
    /* level semantics: an unacknowledged line is asserted again every
     * MMCS_GPS_REASSERT ms (default 10) -- the fork's one INTEVT cell
     * cannot hold a pending event behind the 1 ms tick (live run 1 of
     * 2026-12-03 lost a one-shot 0xD60 that way). The machine runs
     * (a paused one has its virtual clock disabled), so the count
     * carries a lower bound only. */
    start_gps("1", "0xd60", NULL, "-machine mmcs");
    g_autofree char *r = block("7", "00 01 02 03");
    g_assert_nonnull(strstr(r, "landed"));
    g_assert_cmpuint(inj_of(r), ==, 1);
    qtest_clock_step(global_qtest, 120 * 1000 * 1000);
    g_autofree char *r2 = block("7", "00 01 02 03");       /* busy: DROPPED */
    g_assert_nonnull(strstr(r2, "DROPPED"));
    g_assert_cmpuint(inj_of(r2), >=, 1 + 12);

    /* the IST ack drops the line (the bank stays valid): silent again */
    w32(0x14, r32(0x14) & ~FLAG_LANDED);
    unsigned long inj0 = inj_of(block("7", "00 01 02 03"));
    qtest_clock_step(global_qtest, 100 * 1000 * 1000);
    g_assert_cmpuint(inj_of(block("7", "00 01 02 03")), ==, inj0);

    /* released and landed again: exactly one new edge */
    w32(0x0c, r32(0x0c) & ~STAT_RXV);
    g_autofree char *r3 = block("7", "00 01 02 03");
    g_assert_nonnull(strstr(r3, "landed"));
    g_assert_cmpuint(inj_of(r3), ==, inj0 + 1);
    consume();
    qtest_end();

    /* MMCS_GPS_REASSERT=0: wave 2's one shot per rising edge */
    g_setenv("MMCS_GPS", "1", true);
    g_setenv("MMCS_GPS_EVT", "0xd60", true);
    g_unsetenv("MMCS_GPS_IRQGATE");
    g_setenv("MMCS_GPS_REASSERT", "0", true);
    qtest_start("-machine mmcs");
    g_assert_cmpuint(inj_of(block("7", "00 01 02 03")), ==, 1);
    qtest_clock_step(global_qtest, 100 * 1000 * 1000);
    g_assert_cmpuint(inj_of(block("7", "00 01 02 03")), ==, 1);
    consume();
    qtest_end();
    g_unsetenv("MMCS_GPS_REASSERT");
}

static void test_irq_gate(void)
{
    start_gps("1", "0xd60", "1", "-machine mmcs -S");
    g_autofree gchar *path = gps_find_dev();
    qtest_irq_intercept_out_named(global_qtest, path, "irq");

    /* +00 bit17 clear (GPSLib's GPSCreate leaves it so): no injection */
    g_autofree char *r = block("1", "01 02 03 04");
    g_assert_nonnull(strstr(r, "irq=1 inj=0"));
    consume();
    w32(0x00, CTRL_IEN);                          /* the kernel's enable */
    g_autofree char *r2 = block("1", "01 02 03 04");
    g_assert_nonnull(strstr(r2, "irq=1 inj=1"));
    consume();
    /* the channel ISR acks by clearing bit17: gated again */
    w32(0x00, r32(0x00) & ISR_ACK);
    g_autofree char *r3 = block("1", "01 02 03 04");
    g_assert_nonnull(strstr(r3, "irq=1 inj=1"));
    qtest_end();
}

static void test_status(void)
{
    start_gps("1", "0xd60", NULL, "-machine mmcs -S");

    /* the reset state, with nothing staged or counted */
    g_autofree char *r = status();
    g_assert_nonnull(strstr(r, "evt=d60 reassert=10ms irq-gate=off trace=off"));
    g_assert_nonnull(strstr(r, "irq=0 inj=0"));
    g_assert_nonnull(strstr(r, "+00=00000000 +04=00000000 +08=00000000 "
                              "+0c=00010001 +14=00000000"));
    g_assert_nonnull(strstr(r, "bank=free"));
    g_assert_nonnull(strstr(r, "staged=0 rx: landed=0 dropped=0 "
                              "tx: blocks=0 bad=0"));
    g_assert_nonnull(strstr(r, "mmio: seen=0 traced=0 suppressed=0"));
    g_autofree char *t = txlog(false);
    g_assert_nonnull(strstr(t, "no block transmitted yet"));

    /* a landing and one access move the counters and the words */
    g_autofree char *b = block("7", "00 01 02 03");
    g_assert_nonnull(strstr(b, "landed"));
    w32(0x04, 0xa5a50000);
    g_autofree char *r2 = status();
    g_assert_nonnull(strstr(r2, "irq=1 inj=1"));
    g_assert_nonnull(strstr(r2, "+04=a5a50000"));
    g_assert_nonnull(strstr(r2, "+0c=00010001 +14=80000000"));
    g_assert_nonnull(strstr(r2, "rx: landed=1 dropped=0"));
    g_assert_nonnull(strstr(r2, "mmio: seen=1 traced=0 suppressed=0"));
    consume();
    qtest_end();
}

static void test_tx_log(void)
{
    static const uint8_t pl[8] = { 0x10, 0x20, 0x30, 0x40, 0x50, 0x60,
                                   0x70, 0x80 };
    unsigned i;

    start_gps("1", "0", NULL, "-machine mmcs");
    g_autofree char *none = txlog(false);
    g_assert_nonnull(strstr(none, "no block transmitted yet"));

    /* the block as the driver wrote it: header, then the payload */
    send_block(2, pl, sizeof(pl), 0);
    g_autofree char *d = txlog(false);
    g_assert_nonnull(strstr(d, "#1 type=2 len=8 csum=ok -- 16 B kept "
                              "(of 1 block(s))"));
    g_autofree char *want = g_strdup_printf(
        "  0000: 02 00 00 00 00 %02x 08 00 10 20 30 40 50 60 70 80",
        xor_of(pl, sizeof(pl)));
    g_assert_nonnull(strstr(d, want));

    /* a wrong xor is logged as bad, its bytes intact */
    qtest_clock_step(global_qtest, 100000);
    send_block(3, pl, sizeof(pl), 1);
    g_autofree char *d2 = txlog(false);
    g_assert_nonnull(strstr(d2, "#2 type=3 len=8 csum=bad -- 16 B kept"));
    g_autofree char *bad = g_strdup_printf(
        "  0000: 03 00 00 00 00 %02x 08 00 10 20 30 40 50 60 70 80",
        xor_of(pl, sizeof(pl)) ^ 0xff);
    g_assert_nonnull(strstr(d2, bad));

    /* the ring keeps the last 16: 20 blocks -> #5..#20 */
    for (i = 0; i < 18; i++) {
        qtest_clock_step(global_qtest, 100000);
        send_block(2, pl, sizeof(pl), 0);
    }
    g_autofree char *l = txlog(true);
    g_assert_nonnull(strstr(l, "20 block(s) transmitted, last 16 kept:"));
    g_assert_nonnull(strstr(l, "  #5 type=2 len=8 csum=ok (16 B kept)"));
    g_assert_nonnull(strstr(l, "  #20 type=2 len=8 csum=ok (16 B kept)"));
    g_assert_null(strstr(l, "#4 "));
    g_assert_null(strstr(l, "csum=bad"));          /* #2 fell out */
    g_autofree char *st = status();
    g_assert_nonnull(strstr(st, "tx: blocks=20 bad=1"));
    qtest_end();
}

static void test_trace_limit(void)
{
    unsigned i;

    g_setenv("MMCS_GPS", "1", true);
    g_setenv("MMCS_GPS_EVT", "0", true);
    g_unsetenv("MMCS_GPS_IRQGATE");
    g_setenv("MMCS_GPS_TRACE", "1", true);
    qtest_start("-machine mmcs -S");

    /* 600 accesses: the first 512 in full, then one line in 64 (at 576) */
    for (i = 0; i < 600; i++) {
        w32(0x04, i);
    }
    g_autofree char *r = status();
    g_assert_nonnull(strstr(r, "trace=on"));
    g_assert_nonnull(strstr(r, "mmio: seen=600 traced=513 suppressed=87"));
    g_assert_nonnull(strstr(r, "+04=00000257"));  /* the last value */
    g_unsetenv("MMCS_GPS_TRACE");
    qtest_end();
}

static void test_rx_dump(void)
{
    uint8_t pl[32];
    unsigned i;

    for (i = 0; i < sizeof(pl); i++) {
        pl[i] = (uint8_t)(0x11 + 3 * i);
    }
    start_gps("1", "0xd60", NULL, "-machine mmcs -S");
    g_autofree gchar *path = gps_find_dev();
    qtest_irq_intercept_out_named(global_qtest, path, "irq");

    g_autofree char *e = rxdump(false);
    g_assert_nonnull(strstr(e, "bank never written -- type=0 xor=00 len=0"));
    g_autofree char *e2 = rxdump(true);
    g_assert_nonnull(strstr(e2, "0 B staged"));

    /* the staging buffer, as it will be landed */
    g_autofree char *p = payload("de ad be ef");
    g_autofree char *st = rxdump(true);
    g_assert_nonnull(strstr(st, "4 B staged"));
    g_assert_nonnull(strstr(st, "  0000: de ad be ef\r"));

    /* the bank: the header the device wrote, then the payload */
    g_autofree char *b = block("7", hex_of(pl, sizeof(pl)));
    g_assert_nonnull(strstr(b, "landed"));
    g_autofree char *d = rxdump(false);
    g_autofree char *head = g_strdup_printf(
        "bank LANDED (not consumed) -- type=7 xor=%02x len=32",
        xor_of(pl, sizeof(pl)));
    g_assert_nonnull(strstr(d, head));
    g_autofree char *want = g_strdup_printf(
        "  0000: 07 00 00 00 00 %02x 20 00 11 14 17 1a",
        xor_of(pl, sizeof(pl)));
    g_assert_nonnull(strstr(d, want));
    g_autofree char *tail = g_strdup_printf(
        "  0020: %s\r", hex_of(pl + 24, 8));
    g_assert_nonnull(strstr(d, tail));

    /* consumed: the same bytes, the bank is free for the next block */
    consume();
    g_autofree char *d2 = rxdump(false);
    g_assert_nonnull(strstr(d2, "bank free (last block consumed; its bytes "
                                "are kept) -- type=7"));
    g_assert_nonnull(strstr(d2, want));
    qtest_end();
}

/* every line of an mmcs_gps_tx / mmcs_gps_rx dump: "  %04x:" + 32 bytes */
static void assert_dump(const char *dump, const uint8_t *b, size_t n)
{
    GString *want = g_string_new("");
    size_t i, j;

    for (i = 0; i < n; i += 32) {
        g_string_append_printf(want, "  %04x:", (unsigned)i);
        for (j = i; j < i + 32 && j < n; j++) {
            g_string_append_printf(want, " %02x", b[j]);
        }
        g_string_append(want, "\r\n");
    }
    g_assert_nonnull(strstr(dump, want->str));
    g_string_free(want, true);
}

/* uart_send_block (GPSLib 0xc06cd3ac) as the driver runs it for type 2 /
 * type 4 (JRC 1.1: the low word of +08 is written by a whole-word RMW):
 * the busy gate (0xc06cd054 = +00 bit16), the header at B+0, the
 * memcpy_xor'd payload at B+8, then the trigger (0xc06cd038: a whole-word
 * RMW setting +00 bit16). */
static void send_block_driver(uint32_t type, const uint8_t *pl, size_t n,
                              uint32_t keep, uint32_t low_word)
{
    unsigned i;

    g_assert_cmpuint(r32(0x00) & CTRL_TXGO, ==, 0);     /* TX not busy */
    qtest_writel(global_qtest, RAM, type);
    qtest_writew(global_qtest, RAM + 4, (uint16_t)xor_of(pl, n) << 8);
    qtest_writew(global_qtest, RAM + 6, (uint16_t)n);
    for (i = 0; i < n; i++) {
        qtest_writeb(global_qtest, RAM + 8 + i, pl[i]);
    }
    w32(0x08, (r32(0x08) & keep) | low_word);
    w32(0x00, (r32(0x00) & 0xfffeffffu) | CTRL_TXGO);
}

/* The driver's own sequence, as decoded from GPSLib.dll and nk.exe -- the
 * cites are the sibling report's (wave 2 W.2 / W.3, W3.14) and the JRC
 * protocol report's (1.1 / 1.2 / 4.1 / 4.4 / 6.1 / 6.2 / 7.1 / 12.1);
 * every receive wrapper was re-read by the door lane before it changed
 * the model's pending-bit pairing (0xc06cd2dc clears bit 0 with
 * `mov #-2`, 0xc06cd330 bit 1 with `mov #-3`, 0xc06cd10c bit 2 with
 * `mov #-5`, 0xc06cd378 bit 5 with `mov #-33`).
 *
 * GPSCreate probes +0c bits 0-1 BEFORE any +04 write and clears the OAL's
 * gate; the OAL entry sets the gate. The watchdog's re-init runs twice in
 * a row. The IST's re-init block does the +04 RMW. Then one pass per
 * block size: the landing (+14 bit31 + the pending bit), the ISR's 32-bit
 * RMW ack, the IST's bit-31 clear (the line falls; block and pending bit
 * stay), the receive (the gate on +0c bit16, the host's own clear of it
 * -- which reads 1 again right after -- and the wrapper's pending-bit
 * clear). Last the two TX block shapes, type 2 and type 4. */
static void test_driver_contract(void)
{
    static const struct {
        unsigned len;
        uint32_t flag;             /* the +14 bit the wrapper clears */
        const char *wrapper;       /* GPSLib's receive wrapper */
        const char *route;         /* where dispatcher 0xc069d730 sends it */
    } rx[] = {
        { 0x278, 1u << 0, "0xc06cd2dc", "RAW module 0xc06b8bac" },
        { 0x240, 1u << 1, "0xc06cd330", "CMD module 0xc06c0b10" },
        { 40,    1u << 2, "0xc06cd10c", "CMD module 0xc06c0b10" },
        { 32,    1u << 5, "0xc06cd378", "the IST itself (0xc069d1a0)" },
    };
    uint8_t blk[8 + 968];
    uint8_t pl[0x278];
    uint32_t tb0, tb1, ticks;
    unsigned k, i, j;

    /* the machine runs: the TX completion is a timer, and a paused
     * machine's does not fire (test_tx_block's arrangement); the qtest
     * clock moves only on clock_step */
    start_gps("1", "0xd60", NULL, "-machine mmcs");
    g_autofree gchar *path = gps_find_dev();
    qtest_irq_intercept_out_named(global_qtest, path, "irq");

    /* GPSCreate (0xc06927c6..0xc06927de): the first probe precedes the
     * first write -- the model answers 01 at once, so +04 stays untouched
     * and the wait never runs; the bits GPSLib reads clear (0xc06ccfa0 /
     * fb8 / fd0, 0xc06cd084 / 0a8): 2, 3, 4, 22, 23 */
    g_assert_cmpuint(r32(0x0c) & 3u, ==, 1u);
    g_assert_cmpuint(r32(0x0c) & ((7u << 2) | (3u << 22)), ==, 0);
    g_assert_cmpuint(r32(0x04), ==, 0);

    /* the OAL entry of the channel (nk.exe 0x9080c244) sets +00 bit17;
     * GPSCreate clears it (0xc06ccf40(0) at 0xc06927c0) */
    w32(0x00, CTRL_IEN);
    g_assert_cmpuint(r32(0x00) & CTRL_IEN, ==, CTRL_IEN);
    w32(0x00, r32(0x00) & ~CTRL_IEN);
    g_assert_cmpuint(r32(0x00) & CTRL_IEN, ==, 0);

    /* the watchdog's re-init (0xc069d6de..0xc069d7a4), twice in a row as
     * it repeats every 3000 ms while no frame arrives: +04 := 0xa5000000
     * (pool 0xc069d7d8), then `while ((+0c & 3) != 1) wait 10 ms` --
     * unbounded, and satisfied on the very next read -- then 0xc06ccf40(1):
     * +00 bit 17 := 1 */
    for (k = 0; k < 2; k++) {
        w32(0x04, 0xa5000000);
        g_assert_cmpuint(r32(0x04), ==, 0xa5000000);
        g_assert_cmpuint(r32(0x0c) & 3u, ==, 1u);
        w32(0x00, (r32(0x00) & ~CTRL_IEN) | CTRL_IEN);
        g_assert_cmpuint(r32(0x00) & CTRL_IEN, ==, CTRL_IEN);
        g_assert_cmpuint(r32(0x00) & CTRL_TXGO, ==, 0);
    }

    /* the IST's re-init block (0xc069d01c..0xc069d05e): +00 bit 26 :=
     * S+14, bits 3:0 := S+15 & 15, bit 28 := S+22 (the settings bytes
     * are 0 at runtime, JRC 4.4), then 0xc06ccf20(3) at 0xc069d05a:
     * +04 bits 8-11 := 3 -- a whole-word RMW, so it composes onto
     * whatever the register holds */
    w32(0x00, (r32(0x00) & 0xfbffffffu) | ((0u & 1u) << 26));
    w32(0x00, (r32(0x00) & 0xfffffff0u) | (0u & 15u));
    w32(0x00, (r32(0x00) & 0xefffffffu) | ((0u & 1u) << 28));
    g_assert_cmpuint(r32(0x00), ==, CTRL_IEN);
    w32(0x04, (r32(0x04) & 0xfffff0ffu) | (3u << 8));
    g_assert_cmpuint(r32(0x04), ==, 0xa5000300);
    w32(0x04, 0xa5a50000);                          /* GPSCreate's value */
    w32(0x04, (r32(0x04) & 0xfffff0ffu) | (3u << 8));
    g_assert_cmpuint(r32(0x04), ==, 0xa5a50300);

    /* a (re)start request (0xc069f358): +08 low word := 1 by 0xc06ccfe4 */
    w32(0x08, (r32(0x08) & 0xffff0000u) | 1u);
    g_assert_cmpuint(r32(0x08), ==, 1u);

    for (k = 0; k < G_N_ELEMENTS(rx); k++) {
        const unsigned len = rx[k].len;
        const uint32_t flag = rx[k].flag;

        for (i = 0; i < len; i++) {
            pl[i] = (uint8_t)(0x40 + k + 3 * i);
        }
        g_autofree char *r = land_staged("7", pl, len);
        g_assert_nonnull(strstr(r, " -- landed"));
        g_assert_true(get_irq(0));
        g_assert_cmpuint(r32(0x0c), ==, STAT_READY | STAT_RXV);
        g_assert_cmpuint(r32(0x14), ==, FLAG_LANDED | flag);

        /* what the receive will copy: header, then the bytes */
        g_assert_cmpuint(qtest_readl(global_qtest, RAM + BANK), ==, 7);
        g_assert_cmpuint(qtest_readb(global_qtest, RAM + BANK + 4), ==, 0);
        g_assert_cmpuint(qtest_readb(global_qtest, RAM + BANK + 5), ==,
                         xor_of(pl, len));
        g_assert_cmpuint(qtest_readw(global_qtest, RAM + BANK + 6), ==, len);
        for (i = 0; i < len; i++) {
            g_assert_cmpuint(qtest_readb(global_qtest, RAM + BANK + 8 + i),
                             ==, pl[i]);
        }

        /* the dispatcher (0xc069d730) reads the live +14 and routes by
         * the pending bit: 0xc06ccee8 (bit 1) and 0xc06cd0f8 (bit 2) go
         * to the CMD module, 0xc06ccefc (bit 0) to the RAW module -- so a
         * 0x278 block MUST raise bit 0, not bit 1 */
        g_assert_cmpuint(r32(0x14) & 0x27u, ==, flag);

        /* the ISR (nk.exe 0x9080c21c): a 32-bit RMW clearing bit17; the
         * ack leaves the block, the flags and the line alone */
        w32(0x00, r32(0x00) & ISR_ACK);
        g_assert_cmpuint(r32(0x00), ==, 0);
        g_assert_cmpuint(r32(0x14), ==, FLAG_LANDED | flag);
        g_assert_true(get_irq(0));

        /* the IST (0xc069cfec) drops bit31 first -- 0xc06cceb0(0) at
         * 0xc069d06c: the line falls, the block and its pending bit stay
         * for the receive wrapper */
        w32(0x14, r32(0x14) & ~FLAG_LANDED);
        g_assert_cmpuint(r32(0x14), ==, flag);
        g_assert_false(get_irq(0));

        /* one RX bank: until the host has cleared +0c bit16 AND the
         * pending bit, a new block has nowhere to go (JRC 12.3 l) */
        if (k == 0) {
            g_autofree char *d1 = block("9", "01 02 03 04");
            g_assert_nonnull(strstr(d1, "DROPPED (bank busy)"));
            g_autofree char *d2 = block("9", "01 02 03 04");
            g_assert_nonnull(strstr(d2, "bank=held, pending bit up"));
        }

        /* the receive wrapper (rx[k].wrapper): uart_recv_block's gate
         * 0xc06cd0e0 must read 1 ... */
        g_assert_cmpuint(r32(0x0c) & STAT_RXV, ==, STAT_RXV);
        /* ... its copy, then the whole-word RMW clearing bit16
         * (0xc06cd0c0(0), called at 0xc06cd56e) -- and the bit reads 1
         * again on the next read: the next receive's gate */
        w32(0x0c, r32(0x0c) & ~STAT_RXV);
        g_assert_cmpuint(r32(0x0c), ==, STAT_READY | STAT_RXV);
        if (k == 0) {
            g_autofree char *d3 = block("9", "01 02 03 04");
            g_assert_nonnull(strstr(d3, "DROPPED (bank busy)"));
            g_autofree char *d4 = block("9", "01 02 03 04");
            g_assert_nonnull(strstr(d4, "bank=pending bit up"));
        }
        /* ... and the wrapper's own clear of its pending bit (the
         * `mov #-N` store), a whole-word RMW: only now is the bank free */
        w32(0x14, r32(0x14) & ~flag);
        g_assert_cmpuint(r32(0x14), ==, 0);
    }
    g_autofree char *st = status();
    g_assert_nonnull(strstr(st, "rx: landed=4 dropped=4"));
    g_assert_nonnull(strstr(st, "irq=0 inj=4"));
    g_assert_nonnull(strstr(st, "suppressed=0 bank=free"));
    g_assert_cmpuint(r32(0x04), ==, 0xa5a50300);

    /* the time base: the TX type-2 head word is [0xffe4a028] / 818
     * (0xc069ec70), rounded up to even; bit 31 is never set */
    tb0 = r32(0x28);
    g_assert_cmpuint(tb0 & 0x80000000u, ==, 0);
    qtest_clock_step(global_qtest, 1000 * 1000 * 1000);
    tb1 = r32(0x28);
    g_assert_cmpuint(tb1 - tb0, >=, 8180u);
    g_assert_cmpuint(tb1 & 0x80000000u, ==, 0);
    ticks = (tb1 / 818u) + ((tb1 / 818u) & 1u);

    /* TX type 2 (JRC 1.2 / 6.1): 20-B head + 13 records x 16 B = 228 B.
     * head w[0..3] = the time-base ticks, b[5] = the type-4 gate
     * byte[0xc06ebd60] (1 after every start), b[12..13] never set. */
    memset(blk, 0, sizeof(blk));
    stl_le_p(blk + 8, ticks);
    blk[12] = 0x5a;
    blk[13] = 1;
    blk[14] = 0x11;
    blk[15] = 0x22;
    stl_le_p(blk + 16, 0x33445566u);
    blk[22] = 1;
    blk[23] = 2;
    stl_le_p(blk + 24, 0x0a0b0c0du);
    for (i = 0; i < 13; i++) {
        uint8_t *rec = blk + 8 + 20 + 16 * i;

        rec[0] = (uint8_t)i;
        rec[1] = 3;
        rec[2] = 3;
        rec[3] = 2;
        rec[6] = 0x12;
        stl_le_p(rec + 8, 0x3cfd576bu);
        stl_le_p(rec + 12, 0x0fff7fe0u);
    }
    /* after each TX block: +08 = (v & 0xffff0002) | 2 (0xc06cd240..252) */
    send_block_driver(2, blk + 8, 228, 0xffff0002u, 2u);
    g_assert_true(get_irq(0));
    g_assert_cmpuint(r32(0x00) & CTRL_TXGO, ==, CTRL_TXGO);
    qtest_clock_step(global_qtest, 100000);              /* the transmission */
    g_assert_false(get_irq(0));
    g_assert_cmpuint(r32(0x00) & CTRL_TXGO, ==, 0);      /* 0xc06cd054: ready */
    g_assert_cmpuint(r32(0x08), ==, 2u);
    g_autofree char *d2 = txlog(false);
    g_assert_nonnull(strstr(d2, "#1 type=2 len=228 csum=ok -- 236 B kept "
                               "(of 1 block(s))"));
    stl_le_p(blk, 2);                         /* what the driver wrote */
    blk[5] = xor_of(blk + 8, 228);
    stw_le_p(blk + 6, 228);
    assert_dump(d2, blk, 8 + 228);

    /* TX type 4 (JRC 6.2): the payload buffer T carries an 8-B head
     * (w[0..3] stay 0, [T+4] = u32[0xc06ebda0]) and 8 records of 120 B at
     * T+8+120*i = {u32 id + 1, 29 x u32} -- 8 + 8 x 120 = 968 B */
    memset(blk, 0, sizeof(blk));
    stl_le_p(blk + 12, 100160u);
    for (i = 0; i < 8; i++) {
        stl_le_p(blk + 16 + 120 * i, i + 1);
        for (j = 0; j < 29; j++) {
            stl_le_p(blk + 16 + 120 * i + 4 + 4 * j,
                     0x8b000000u | (i << 8) | j);
        }
    }
    g_assert_cmpuint(8 + 8 + 120 * 7 + 4 + 4 * 28 + 4, ==, 8 + 968);
    /* after a type 4: +08 = (v & 0xffff0000) | type (0xc06cd2aa..2bc) */
    send_block_driver(4, blk + 8, 968, 0xffff0000u, 4u);
    g_assert_true(get_irq(0));
    qtest_clock_step(global_qtest, 100000);
    g_assert_false(get_irq(0));
    g_assert_cmpuint(r32(0x08), ==, 4u);
    g_autofree char *d4 = txlog(false);
    g_assert_nonnull(strstr(d4, "#2 type=4 len=968 csum=ok -- 976 B kept "
                               "(of 2 block(s))"));
    stl_le_p(blk, 4);
    blk[5] = xor_of(blk + 8, 968);
    stw_le_p(blk + 6, 968);
    assert_dump(d4, blk, 8 + 968);
    g_autofree char *dl = txlog(true);
    g_assert_nonnull(strstr(dl, "2 block(s) transmitted, last 2 kept:"));
    g_assert_nonnull(strstr(dl, "  #1 type=2 len=228 csum=ok (236 B kept)"));
    g_assert_nonnull(strstr(dl, "  #2 type=4 len=968 csum=ok (976 B kept)"));
    g_autofree char *st2 = status();
    g_assert_nonnull(strstr(st2, "tx: blocks=2 bad=0"));
    g_assert_nonnull(strstr(st2, "irq=0 inj=6"));
    qtest_end();
}

static void test_default_off(void)
{
    start_gps("0", "0", NULL, "-machine mmcs");
    /* no object, no address-space region, verbs report unarmed */
    g_autofree gchar *path = gps_find_dev();
    g_autofree char *mtree = qtest_hmp(global_qtest, "info mtree");
    g_assert_null(path);
    g_assert_null(strstr(mtree, "mmcs-gps"));
    g_assert_null(strstr(mtree, "ffe4a000"));
    g_assert_null(strstr(mtree, "ffe4a400"));
    g_autofree char *r = block("1", "24 47");
    g_assert_nonnull(strstr(r, "not armed"));
    g_autofree char *p = payload("24 47");
    g_assert_nonnull(strstr(p, "not armed"));
    g_autofree char *st = status();
    g_assert_nonnull(strstr(st, "not armed"));
    g_autofree char *t = txlog(false);
    g_assert_nonnull(strstr(t, "not armed"));
    g_autofree char *tl = txlog(true);
    g_assert_nonnull(strstr(tl, "not armed"));
    g_autofree char *rd = rxdump(false);
    g_assert_nonnull(strstr(rd, "not armed"));
    g_autofree char *rs = rxdump(true);
    g_assert_nonnull(strstr(rs, "not armed"));
    qtest_end();
}

int main(int argc, char *argv[])
{
    g_test_init(&argc, &argv, NULL);
    qtest_add_func("/mmcs/gps/reset-defaults", test_reset_defaults);
    qtest_add_func("/mmcs/gps/control-words", test_control_words);
    qtest_add_func("/mmcs/gps/tx-block", test_tx_block);
    qtest_add_func("/mmcs/gps/rx-block", test_rx_block);
    qtest_add_func("/mmcs/gps/rx-consume", test_rx_consume);
    qtest_add_func("/mmcs/gps/rx-size-flags", test_rx_size_flags);
    qtest_add_func("/mmcs/gps/irq-inject", test_irq_inject);
    qtest_add_func("/mmcs/gps/irq-gate", test_irq_gate);
    qtest_add_func("/mmcs/gps/irq-reassert", test_irq_reassert);
    qtest_add_func("/mmcs/gps/status", test_status);
    qtest_add_func("/mmcs/gps/tx-log", test_tx_log);
    qtest_add_func("/mmcs/gps/trace-limit", test_trace_limit);
    qtest_add_func("/mmcs/gps/rx-dump", test_rx_dump);
    qtest_add_func("/mmcs/gps/driver-contract", test_driver_contract);
    qtest_add_func("/mmcs/gps/default-off", test_default_off);
    return g_test_run();
}
