/*
 * MMCS DTD display-side hardware model (L82/S49, the static46 contract).
 *
 * The DTD1: stream driver (DTD.dll) maps these MMIO blocks at init
 * (static46 §4.5, VirtualCopy PAGE_PHYSICAL):
 *   VI   0xFFC50000/0x1000        (video input unit)
 *   SRAM 0x18000000/0x800         (the persistent record @+0x400:
 *                                  [0]=w [1]=h [0x1f]=~sum([0..0x1e]) —
 *                                  the display-resolution source; a bad
 *                                  checksum makes DTD_Init read w/h = 0)
 *   PIO  0xFFC40004 + 0xFFC41004 + 0xFFC42004 + 0xFFC43004 (+8/+0xC
 *                                  pointer cells; the pin-state reads)
 *   MISC 0xFF802024               (the PIO lib's fifth absolute read)
 *   ADC  0xFFC58000/page          (the ADC regs +4, +0x18..+0x34)
 * The 2DG/DU windows themselves are covered by mmcs-2dg.c (the carve
 * there). This file fills the gaps so DTD_Init's mapping + its first
 * register sweep run non-faulting.
 *
 * Env: MMCS_DTD=1 arms the carve (default off, the additive pattern).
 * MMCS_DTD_LOG=1 prints the first N register accesses per block.
 */
#include "qemu/osdep.h"
#include "hw/hw.h"
#include "hw/sh4/mmcs-dtd.h"
#include "exec/address-spaces.h"
#include "exec/hwaddr.h"
#include "exec/memory.h"
#include "qemu/log.h"

/* ---- the access log (bounded) ---------------------------------------- */
#define DTD_LOG_MAX 24
static int dtd_vi_n, dtd_pio_n, dtd_adc_n, dtd_misc_n, dtd_sram_n;

static uint32_t dtd_rlog(const char *blk, int *n, hwaddr addr,
                         uint32_t def)
{
    if (getenv("MMCS_DTD_LOG") && *n < DTD_LOG_MAX) {
        (*n)++;
        fprintf(stderr, "MMCS-DTD: %s read  %08llx -> %08x\n",
                blk, (unsigned long long)addr, def);
    }
    return def;
}
static void dtd_wlog(const char *blk, int *n, hwaddr addr, uint32_t val)
{
    if (getenv("MMCS_DTD_LOG") && *n < DTD_LOG_MAX) {
        (*n)++;
        fprintf(stderr, "MMCS-DTD: %s write %08llx <- %08x\n",
                blk, (unsigned long long)addr, val);
    }
}

/* ---- VI (0xFFC50000, 0x1000): the video-input unit ------------------- */
static uint64_t mmcs_dtd_vi_read(void *opaque, hwaddr addr, unsigned size)
{
    return dtd_rlog("VI", &dtd_vi_n, addr, 0);
}
static void mmcs_dtd_vi_write(void *opaque, hwaddr addr,
                              uint64_t val, unsigned size)
{
    dtd_wlog("VI", &dtd_vi_n, addr, (uint32_t)val);
}
static const MemoryRegionOps mmcs_dtd_vi_ops = {
    .read = mmcs_dtd_vi_read,
    .write = mmcs_dtd_vi_write,
    .endianness = DEVICE_NATIVE_ENDIAN,
    .impl.min_access_size = 4,
    .impl.max_access_size = 4,
};

/* ---- the SRAM record (0x18000000 + 0x400) -----------------------------
 * DTD_Init (static46 §4.5): words [0]/[1] = the display w/h IF the
 * checksum [0x1f] == ~sum([0..0x1e]) holds, else 0. The MMCS panel is
 * 800x480 (the loader-paint lineage). The record is 0x80 bytes. */
#define DTD_SRAM_W 800
#define DTD_SRAM_H 480
static uint32_t sram_rec[0x20];

static void dtd_sram_record_init(void)
{
    memset(sram_rec, 0, sizeof(sram_rec));
    sram_rec[0] = DTD_SRAM_W;
    sram_rec[1] = DTD_SRAM_H;
    /* [2..5] = the register values the vendor persists — 0 is legal */
    {
        uint32_t sum = 0;
        int i;
        for (i = 0; i < 0x1f; i++) {
            sum += sram_rec[i];
        }
        sram_rec[0x1f] = ~sum;      /* the checksum law */
    }
}

static uint64_t mmcs_dtd_sram_read(void *opaque, hwaddr addr,
                                   unsigned size)
{
    if (addr >= 0x400 && addr < 0x480
        && size == 4 && !((addr - 0x400) & 3)) {
        uint32_t v = sram_rec[(addr - 0x400) >> 2];
        return dtd_rlog("SRAM", &dtd_sram_n, addr, v);
    }
    return dtd_rlog("SRAM", &dtd_sram_n, addr, 0);
}
static void mmcs_dtd_sram_write(void *opaque, hwaddr addr,
                                uint64_t val, unsigned size)
{
    if (addr >= 0x400 && addr < 0x480
        && size == 4 && !((addr - 0x400) & 3)) {
        sram_rec[(addr - 0x400) >> 2] = (uint32_t)val;
    }
    dtd_wlog("SRAM", &dtd_sram_n, addr, (uint32_t)val);
}
static const MemoryRegionOps mmcs_dtd_sram_ops = {
    .read = mmcs_dtd_sram_read,
    .write = mmcs_dtd_sram_write,
    .endianness = DEVICE_NATIVE_ENDIAN,
    .impl.min_access_size = 4,
    .impl.max_access_size = 4,
};

/* ---- the PIO banks (0xFFC4x000, the +4 pin reads + the +8/+0xC ptrs) -- */
static uint64_t mmcs_dtd_pio_read(void *opaque, hwaddr addr,
                                  unsigned size)
{
    /* The pin-state reads at +4: bit0 is the port's live state. The
     * driver stores the results into its tables and does not gate on
     * them at init (static46 §4.2 — the reads are data, not gates). */
    return dtd_rlog("PIO", &dtd_pio_n, addr, 0);
}
static void mmcs_dtd_pio_write(void *opaque, hwaddr addr,
                               uint64_t val, unsigned size)
{
    dtd_wlog("PIO", &dtd_pio_n, addr, (uint32_t)val);
}
static const MemoryRegionOps mmcs_dtd_pio_ops = {
    .read = mmcs_dtd_pio_read,
    .write = mmcs_dtd_pio_write,
    .endianness = DEVICE_NATIVE_ENDIAN,
    .impl.min_access_size = 4,
    .impl.max_access_size = 4,
};

/* ---- the misc read at 0xFF802024 ------------------------------------- */
static uint64_t mmcs_dtd_misc_read(void *opaque, hwaddr addr,
                                   unsigned size)
{
    return dtd_rlog("MISC", &dtd_misc_n, addr, 0);
}
static void mmcs_dtd_misc_write(void *opaque, hwaddr addr,
                                uint64_t val, unsigned size)
{
    dtd_wlog("MISC", &dtd_misc_n, addr, (uint32_t)val);
}
static const MemoryRegionOps mmcs_dtd_misc_ops = {
    .read = mmcs_dtd_misc_read,
    .write = mmcs_dtd_misc_write,
    .endianness = DEVICE_NATIVE_ENDIAN,
    .impl.min_access_size = 4,
    .impl.max_access_size = 4,
};

/* ---- the ADC (0xFFC58000, one page) ---------------------------------- */
static uint64_t mmcs_dtd_adc_read(void *opaque, hwaddr addr,
                                  unsigned size)
{
    return dtd_rlog("ADC", &dtd_adc_n, addr, 0);
}
static void mmcs_dtd_adc_write(void *opaque, hwaddr addr,
                               uint64_t val, unsigned size)
{
    dtd_wlog("ADC", &dtd_adc_n, addr, (uint32_t)val);
}
static const MemoryRegionOps mmcs_dtd_adc_ops = {
    .read = mmcs_dtd_adc_read,
    .write = mmcs_dtd_adc_write,
    .endianness = DEVICE_NATIVE_ENDIAN,
    .impl.min_access_size = 4,
    .impl.max_access_size = 4,
};

/* ---- the carve (call from mmcs.c's init, after the 2dg carve) -------- */
static int dtd_carved;

void mmcs_dtd_carve(void)
{
    if (dtd_carved) {
        return;
    }
    dtd_carved = 1;
    dtd_sram_record_init();

    MemoryRegion *vi = g_new(MemoryRegion, 1);
    memory_region_init_io(vi, NULL, &mmcs_dtd_vi_ops, NULL,
                          "mld.dtd-vi", 0x1000);
    memory_region_add_subregion_overlap(get_system_memory(),
                                        0xFFC50000, vi, 1);

    MemoryRegion *sr = g_new(MemoryRegion, 1);
    memory_region_init_io(sr, NULL, &mmcs_dtd_sram_ops, NULL,
                          "mld.dtd-sram", 0x800);
    memory_region_add_subregion_overlap(get_system_memory(),
                                        0x18000000, sr, 1);

    static const hwaddr pio_base[4] = {
        0xFFC40000, 0xFFC41000, 0xFFC42000, 0xFFC43000
    };
    for (int i = 0; i < 4; i++) {
        MemoryRegion *p = g_new(MemoryRegion, 1);
        memory_region_init_io(p, NULL, &mmcs_dtd_pio_ops, NULL,
                              "mld.dtd-pio", 0x1000);
        memory_region_add_subregion_overlap(get_system_memory(),
                                            pio_base[i], p, 1);
    }

    MemoryRegion *ms = g_new(MemoryRegion, 1);
    memory_region_init_io(ms, NULL, &mmcs_dtd_misc_ops, NULL,
                          "mld.dtd-misc", 0x1000);
    memory_region_add_subregion_overlap(get_system_memory(),
                                        0xFF802000, ms, 1);

    MemoryRegion *ad = g_new(MemoryRegion, 1);
    memory_region_init_io(ad, NULL, &mmcs_dtd_adc_ops, NULL,
                          "mld.dtd-adc", 0x1000);
    memory_region_add_subregion_overlap(get_system_memory(),
                                        0xFFC58000, ad, 1);

    fprintf(stderr, "MMCS: DTD blocks carved — VI 0xFFC50000 + SRAM "
            "0x18000000 (record: %ux%u, checksum OK) + 4xPIO "
            "0xFFC4x000 + MISC 0xFF802000 + ADC 0xFFC58000\n",
            DTD_SRAM_W, DTD_SRAM_H);
}
