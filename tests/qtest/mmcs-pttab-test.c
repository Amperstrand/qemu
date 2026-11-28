/*
 * MMCS fork qtest: MMCS_PTTAB — the page-table identity window
 * (L82/S343-345, the clock breakthrough's knob).
 *
 * Contract: with MMCS_PTTAB the machine exposes an 8MB RAM at
 * PA 0x0 (the vendor's fixed page-table VAs: the L1 at
 * 0x4C0000-class, the L2s at 0x29xxxx) so the TLB-miss handler's
 * own PTE walk resolves; the tlb_fill's identity window serves
 * the VAs 0x100000-0x800000 (the null page's diagnostic stays
 * unmapped below 0x1000). Without the knob the region reads
 * garbage/fails (the double-fault loop's fuel).
 */
#include "qemu/osdep.h"
#include "libqtest-single.h"

static uint32_t r32(uint64_t addr)
{
    return qtest_readl(global_qtest, addr);
}

static void w32(uint64_t addr, uint32_t v)
{
    qtest_writel(global_qtest, addr, v);
}

static void test_pttab_storage(void)
{
    qtest_start("-machine mmcs");
    /* with the knob: the identity window holds data at the walk's
     * own addresses (the L1 region + the L2 region) */
    w32(0x004C0000, 0x600df00d);
    g_assert_cmphex(r32(0x004C0000), ==, 0x600df00d);
    w32(0x0029003C, 0x52534e47);          /* the observed L2 tea */
    g_assert_cmphex(r32(0x0029003C), ==, 0x52534e47);
    w32(0x007FFFFC, 0x4c415354);          /* the window's last word */
    g_assert_cmphex(r32(0x007FFFFC), ==, 0x4c415354);
    /* the null page (PA 0) belongs to the pre-existing boot mapping
     * (the ROM wins the overlap) — not this knob's contract; the
     * VA-level service floor at 0x1000 is the tlb_fill law, tested
     * by the census A/Bs (the S345 record) */
    qtest_quit(global_qtest);
}

int main(int argc, char **argv)
{
    g_test_init(&argc, &argv, NULL);
    setenv("MMCS_PTTAB", "1", 1);
    qtest_add_func("mmcs/pttab_storage", test_pttab_storage);
    return g_test_run();
}
