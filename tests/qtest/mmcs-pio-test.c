/*
 * MMCS fork qtest (card 07, 2026-12-05): the PIO view of the 0xFFC4x000
 * port banks (hw/sh4/sh7777.c sh7777_pio_init) -- env MMCS_PIO (on unless
 * "0"; default off).
 *
 * The contract:
 *   - default off (unset, "" or "0"): no sh7777.intc window exists and the
 *     banks are the unassigned bus -- every register reads 0 and no write
 *     is kept
 *   - on: four 0x10-byte windows sh7777.intc0..3 at 0xFFC40000 + b*0x1000,
 *     priority 2; bank 0 +0C reads 0x100 from reset (the strap), banks
 *     1-3 read 0
 *   - the registers keep sh7777_init's bank semantics for every other bit:
 *     +04 = pending & ~mask, +08 = the mask register, +0C = pending | input
 *     (the input levels are the card 07 addition)
 *   - the vendor reader's rule (SYS.dll FUN_c0764e5c, 0xc0764e5c): bit
 *     n < 0x80 of bank n>>5 is read through +08 (16-bit halves) when the
 *     init-time snapshot of +04 (FUN_c0764d08) has the bit, else through
 *     +0C (32-bit). It returns 1 for n = 8 and 0 for every other n, and
 *     keeps doing so under any guest traffic to +08/+0C and under a fresh
 *     snapshot: the strap never appears in +04 (it is not an interrupt
 *     source), so the rule always selects +0C, where it is 1
 *   - the banks are separate: a mask written to one bank is not read in
 *     another (the region-offset decode made all four banks read bank 0)
 *   - the strap is not ackable, not maskable, and survives a system reset
 *   - narrow accesses split the 32-bit words (the reader's 16-bit +08)
 *   - MMCS_DTD=1 (the page-wide all-zero PIO stubs, priority 1, inside the
 *     MMCS_MLD block) composes: the machine starts, the strap reads 1,
 *     the stub keeps 0x10..0xfff of every page
 */
#include "qemu/osdep.h"
#include "libqtest-single.h"

#define BANK(b, off) (0xFFC40000 + ((uint64_t)(b) << 12) + (off))
#define STRAP 0x100u                   /* bank 0, bit 8 */
#define WIN0 "ffc40000-00000000ffc4000f (prio 2, i/o): sh7777.intc0"
#define DTD_TAIL "ffc40010-00000000ffc40fff (prio 1, i/o): mld.dtd-pio"

static uint32_t r32(uint64_t a)
{
    return qtest_readl(global_qtest, a);
}

static void w32(uint64_t a, uint32_t v)
{
    qtest_writel(global_qtest, a, v);
}

static gchar *mtree_flat(void)
{
    return qtest_hmp(global_qtest, "info mtree -f");
}

/* one machine: MMCS_PIO = pio (NULL: unset), MMCS_DTD = dtd (NULL: unset),
 * MMCS_MLD = mld ("1", or NULL: unset -- the knob is presence-based, so
 * "0" would arm the loader world) */
static void start(const char *pio, const char *dtd, const char *mld)
{
    if (pio) {
        g_setenv("MMCS_PIO", pio, true);
    } else {
        g_unsetenv("MMCS_PIO");
    }
    if (dtd) {
        g_setenv("MMCS_DTD", dtd, true);
    } else {
        g_unsetenv("MMCS_DTD");
    }
    if (mld) {
        g_setenv("MMCS_MLD", mld, true);
    } else {
        g_unsetenv("MMCS_MLD");
    }
    qtest_start("-machine mmcs -S");
}

/* the one-time init FUN_c0764d08: +04 of the four banks, latched */
static void pio_init_snapshot(uint32_t snap[4])
{
    unsigned b;

    for (b = 0; b < 4; b++) {
        snap[b] = r32(BANK(b, 0x04));
    }
}

/* the vendor reader FUN_c0764e5c for bit numbers 0x00-0x7f, on the live
 * registers: +08 as 16-bit halves when the snapshot has the bit, else +0C
 * as the 32-bit word; the value is (register >> bit) & 1 */
static unsigned vendor_bit(unsigned n, const uint32_t snap[4])
{
    unsigned bank = n >> 5, bit = n & 31;

    if (snap[bank] & (1u << bit)) {
        return (qtest_readw(global_qtest, BANK(bank, 0x08 + 2 * (bit >> 1)))
                >> (bit & 15)) & 1;
    }
    return (r32(BANK(bank, 0x0c)) >> bit) & 1;
}

/* over all 128 bank bits exactly one reads 1, and it is number 8
 * (SYS.dll's SYS_PIOThread poll, FUN_c0765098(8)) */
static void assert_only_bit8(const uint32_t snap[4])
{
    unsigned n, ones = 0;

    for (n = 0; n < 0x80; n++) {
        if (vendor_bit(n, snap)) {
            g_assert_cmpuint(n, ==, 8);
            ones++;
        }
    }
    g_assert_cmpuint(ones, ==, 1);
}

/* the vendor writer (kernel.dll FUN_9080d5a8): a 32-bit read-modify-write
 * of +08 through the same bank's table */
static void vendor_write(unsigned n, unsigned v)
{
    unsigned bank = n >> 5, bit = n & 31;
    uint32_t m = r32(BANK(bank, 0x08));

    w32(BANK(bank, 0x08), (~(1u << bit) & m) | ((v & 1u) << bit));
}

static void test_default_off(void)
{
    static const char *offs[] = { NULL, "", "0" };
    unsigned k, b;

    /* unset, empty and "0" are the same world: the unassigned bus */
    for (k = 0; k < G_N_ELEMENTS(offs); k++) {
        start(offs[k], NULL, NULL);
        g_autofree gchar *m = mtree_flat();
        g_assert_null(strstr(m, "sh7777.intc"));
        g_assert_null(strstr(m, "ffc40000"));
        for (b = 0; b < 4; b++) {
            g_assert_cmpuint(r32(BANK(b, 0x00)), ==, 0);
            g_assert_cmpuint(r32(BANK(b, 0x04)), ==, 0);
            g_assert_cmpuint(r32(BANK(b, 0x08)), ==, 0);
            g_assert_cmpuint(r32(BANK(b, 0x0c)), ==, 0);
        }
        /* nothing keeps a write: the fatal branch's two reads stay 0 */
        w32(BANK(0, 0x08), 0xffffffff);
        w32(BANK(0, 0x0c), 0xffffffff);
        g_assert_cmpuint(r32(BANK(0, 0x08)), ==, 0);
        g_assert_cmpuint(r32(BANK(0, 0x0c)), ==, 0);
        qtest_end();
    }
}

static void test_on_unless_zero(void)
{
    /* the repo convention (mmcs.c mmcs_env_on): anything but "0" is on */
    start("yes", NULL, NULL);
    g_assert_nonnull(strstr(mtree_flat(), WIN0));
    g_assert_cmpuint(r32(BANK(0, 0x0c)), ==, STRAP);
    qtest_end();
}

static void test_windows(void)
{
    unsigned b;

    start("1", NULL, NULL);
    g_autofree gchar *m = mtree_flat();
    g_assert_nonnull(strstr(m, WIN0));
    g_assert_nonnull(strstr(m,
        "ffc41000-00000000ffc4100f (prio 2, i/o): sh7777.intc1"));
    g_assert_nonnull(strstr(m,
        "ffc42000-00000000ffc4200f (prio 2, i/o): sh7777.intc2"));
    g_assert_nonnull(strstr(m,
        "ffc43000-00000000ffc4300f (prio 2, i/o): sh7777.intc3"));
    /* the windows are 0x10 bytes: the next word of the page is still
     * nobody's */
    g_assert_null(strstr(m, "ffc40010"));

    /* from reset: the strap in bank 0's pin-state register, nothing else */
    for (b = 0; b < 4; b++) {
        g_assert_cmpuint(r32(BANK(b, 0x00)), ==, 0);
        g_assert_cmpuint(r32(BANK(b, 0x04)), ==, 0);
        g_assert_cmpuint(r32(BANK(b, 0x08)), ==, 0);
        g_assert_cmpuint(r32(BANK(b, 0x0c)), ==, b == 0 ? STRAP : 0);
    }
    qtest_end();
}

static void test_reader_rule(void)
{
    uint32_t snap[4];

    start("1", NULL, NULL);

    /* the PIO thread's first poll: the init snapshot, then bit 8 twice */
    pio_init_snapshot(snap);
    g_assert_cmpuint(snap[0], ==, 0);
    g_assert_cmpuint(vendor_bit(8, snap), ==, 1);
    assert_only_bit8(snap);

    /* the driver's own traffic: the writer's read-modify-write on +08
     * (bits 0, 5 and 31 of bank 0, bit 3 of bank 2) */
    vendor_write(0, 1);
    vendor_write(5, 1);
    vendor_write(31, 1);
    vendor_write(0x43, 1);
    g_assert_cmpuint(r32(BANK(0, 0x08)), ==, 0x80000021);
    g_assert_cmpuint(r32(BANK(2, 0x08)), ==, 1u << 3);
    vendor_write(5, 0);
    g_assert_cmpuint(r32(BANK(0, 0x08)), ==, 0x80000001);

    /* +04 stays 0 (nothing is pending), so a FRESH snapshot selects the
     * same registers: the rule's answer does not depend on when the
     * driver took its snapshot */
    g_assert_cmpuint(r32(BANK(0, 0x04)), ==, 0);
    assert_only_bit8(snap);
    uint32_t fresh[4];
    pio_init_snapshot(fresh);
    g_assert_cmpuint(fresh[0], ==, 0);
    assert_only_bit8(fresh);

    /* the strap in the mask register changes nothing either: pending bit 8
     * is never set, so +04 still reads the bit 0 -- +0C stays live */
    vendor_write(8, 1);
    g_assert_cmpuint(r32(BANK(0, 0x08)) & STRAP, ==, STRAP);
    g_assert_cmpuint(r32(BANK(0, 0x04)), ==, 0);
    pio_init_snapshot(fresh);
    assert_only_bit8(fresh);
    vendor_write(8, 0);
    g_assert_cmpuint(r32(BANK(0, 0x08)) & STRAP, ==, 0);

    /* the IST's ack (a write of 1s to +0C) clears pending bits only: the
     * strap is the pin's level, not a latch */
    w32(BANK(0, 0x0c), 0xffffffff);
    g_assert_cmpuint(r32(BANK(0, 0x0c)), ==, STRAP);
    w32(BANK(0, 0x0c), STRAP);
    g_assert_cmpuint(r32(BANK(0, 0x0c)), ==, STRAP);
    assert_only_bit8(snap);
    qtest_end();
}

static void test_bank_separation(void)
{
    unsigned b;

    start("1", NULL, NULL);

    /* a mask in bank 0 is read in bank 0 only */
    w32(BANK(0, 0x08), 0xffffffff);
    for (b = 1; b < 4; b++) {
        g_assert_cmpuint(r32(BANK(b, 0x08)), ==, 0);
    }
    w32(BANK(2, 0x08), 0xa5a5a5a5);
    g_assert_cmpuint(r32(BANK(0, 0x08)), ==, 0xffffffff);
    g_assert_cmpuint(r32(BANK(1, 0x08)), ==, 0);
    g_assert_cmpuint(r32(BANK(2, 0x08)), ==, 0xa5a5a5a5);
    g_assert_cmpuint(r32(BANK(3, 0x08)), ==, 0);

    /* and the strap lives in bank 0 only */
    g_assert_cmpuint(r32(BANK(0, 0x0c)), ==, STRAP);
    for (b = 1; b < 4; b++) {
        g_assert_cmpuint(r32(BANK(b, 0x0c)), ==, 0);
    }
    uint32_t snap[4];
    pio_init_snapshot(snap);
    assert_only_bit8(snap);
    qtest_end();
}

static void test_narrow_access(void)
{
    start("1", NULL, NULL);

    /* reads split the 32-bit word (little endian) */
    g_assert_cmpuint(qtest_readw(global_qtest, BANK(0, 0x0c)), ==, 0x0100);
    g_assert_cmpuint(qtest_readw(global_qtest, BANK(0, 0x0e)), ==, 0);
    g_assert_cmpuint(qtest_readb(global_qtest, BANK(0, 0x0c)), ==, 0x00);
    g_assert_cmpuint(qtest_readb(global_qtest, BANK(0, 0x0d)), ==, 0x01);
    g_assert_cmpuint(qtest_readw(global_qtest, BANK(0, 0x08)), ==, 0);
    g_assert_cmpuint(qtest_readw(global_qtest, BANK(0, 0x0a)), ==, 0);

    /* writes touch their bytes only: the high half, then one byte of the
     * low half, of the mask register */
    qtest_writew(global_qtest, BANK(0, 0x0a), 0x1234);
    g_assert_cmpuint(r32(BANK(0, 0x08)), ==, 0x12340000);
    qtest_writeb(global_qtest, BANK(0, 0x08), 0x5a);
    g_assert_cmpuint(r32(BANK(0, 0x08)), ==, 0x1234005a);
    g_assert_cmpuint(qtest_readw(global_qtest, BANK(0, 0x0a)), ==, 0x1234);

    /* a narrow ack clears its bytes of pending and nothing of the strap */
    qtest_writeb(global_qtest, BANK(0, 0x0f), 0xff);
    g_assert_cmpuint(r32(BANK(0, 0x0c)), ==, STRAP);
    qtest_writew(global_qtest, BANK(0, 0x0c), 0xffff);
    g_assert_cmpuint(r32(BANK(0, 0x0c)), ==, STRAP);

    /* the unmodelled words read 0 and keep nothing, at every width */
    qtest_writel(global_qtest, BANK(0, 0x00), 0xdeadbeef);
    qtest_writeb(global_qtest, BANK(0, 0x07), 0xff);
    qtest_writew(global_qtest, BANK(0, 0x06), 0xbeef);
    g_assert_cmpuint(r32(BANK(0, 0x00)), ==, 0);
    g_assert_cmpuint(qtest_readw(global_qtest, BANK(0, 0x06)), ==, 0);
    qtest_end();
}

static void test_reset(void)
{
    unsigned b;

    start("1", NULL, NULL);
    w32(BANK(0, 0x08), 0xffffffff);
    w32(BANK(3, 0x08), 0x1234);
    g_assert_cmpuint(r32(BANK(0, 0x08)), ==, 0xffffffff);

    /* a system reset: the guest's registers come back clear, the strap
     * is still there */
    qtest_hmp(global_qtest, "system_reset");
    for (b = 0; b < 4; b++) {
        g_assert_cmpuint(r32(BANK(b, 0x04)), ==, 0);
        g_assert_cmpuint(r32(BANK(b, 0x08)), ==, 0);
        g_assert_cmpuint(r32(BANK(b, 0x0c)), ==, b == 0 ? STRAP : 0);
    }
    uint32_t snap[4];
    pio_init_snapshot(snap);
    assert_only_bit8(snap);
    qtest_end();
}

static void test_dtd_composes(void)
{
    /* the DTD carve alone (inside the MMCS_MLD block): its page-wide
     * stub answers 0 -- the PIO thread's world as before this card */
    start(NULL, "1", "1");
    g_autofree gchar *m0 = mtree_flat();
    g_assert_nonnull(strstr(m0, "mld.dtd-pio"));
    g_assert_null(strstr(m0, "sh7777.intc"));
    g_assert_cmpuint(r32(BANK(0, 0x0c)), ==, 0);
    qtest_end();

    /* both knobs: no overlap abort; the PIO model owns 0x00..0x0f of every
     * page, the stub keeps 0x10..0xfff */
    start("1", "1", "1");
    g_autofree gchar *m = mtree_flat();
    g_assert_nonnull(strstr(m, WIN0));
    g_assert_nonnull(strstr(m, DTD_TAIL));
    g_assert_cmpuint(r32(BANK(0, 0x0c)), ==, STRAP);
    w32(BANK(0, 0x08), 0x1234);
    g_assert_cmpuint(r32(BANK(0, 0x08)), ==, 0x1234);
    w32(BANK(0, 0x10), 0xdeadbeef);
    g_assert_cmpuint(r32(BANK(0, 0x10)), ==, 0);
    g_assert_cmpuint(r32(BANK(0, 0x800)), ==, 0);
    uint32_t snap[4];
    pio_init_snapshot(snap);
    assert_only_bit8(snap);
    qtest_end();
}

int main(int argc, char *argv[])
{
    g_test_init(&argc, &argv, NULL);
    qtest_add_func("/mmcs/pio/default-off", test_default_off);
    qtest_add_func("/mmcs/pio/on-unless-zero", test_on_unless_zero);
    qtest_add_func("/mmcs/pio/windows", test_windows);
    qtest_add_func("/mmcs/pio/reader-rule", test_reader_rule);
    qtest_add_func("/mmcs/pio/bank-separation", test_bank_separation);
    qtest_add_func("/mmcs/pio/narrow-access", test_narrow_access);
    qtest_add_func("/mmcs/pio/reset", test_reset);
    qtest_add_func("/mmcs/pio/dtd-composes", test_dtd_composes);
    return g_test_run();
}
