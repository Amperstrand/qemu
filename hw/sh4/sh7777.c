/*
 * SH7777-class interrupt/timer block for the MMCS E12 head unit.
 *
 * Addresses (from OAL literals in the XIP kernel):
 *   CMT/timer: 0xFFC080C0/C4/C8/D8/E4/EC/F0/F4 (F4 = live counter, polled)
 *   INTC banks: 0xFFC40004/8/C, 0xFFC41004/C, 0xFFC42004/C, 0xFFC43004/C
 *     read  +04 = pending status (kernel polls this)
 *     +08     = mask (assumed)
 *     write +0C = ack (assumed; semantics confirmed from OAL code)
 *
 * Delivery: CMT expiry sets a pending bit in bank 0 and asserts the CPU IRQ
 * line (borrowed from the stock INTC so the standard INTEVT/VBR path runs).
 * The kernel's dispatcher reads INTEVT, then reads the bank status to find
 * the source, then acks at bank+0x0C which deasserts.
 *
 * All register semantics are provisional until cross-checked with the OAL
 * decompile; MMCS_TRACE_SH7777=1 logs every access so the OAL's programming
 * sequence teaches us the real protocol.
 *
 * WIRING (2026-12-05, card 07): sh7777_init() -- CMT + banks + CPG -- has NO
 * caller in the MMCS machine (mmcs.c runs its own polled syscon at the CMT
 * base and a stub at the CPG base; mmcs-chanflash.c says the same), so
 * 0xFFC4x000 is unassigned there and reads 0. sh7777_pio_init() maps ONLY
 * the four bank windows, behind MMCS_PIO (read in mmcs.c; default off).
 *
 * THE PIO VIEW (card 07): the vendor PIO library (SYS.dll FUN_c0764e5c, and
 * the same code in 13 other corpus programs) reads bit n < 0x80 of bank
 * 0xFFC40000 + (n>>5)*0x1000 through the +08 table (16-bit) when the
 * init-time snapshot of +04 has the bit, else through the +0C table
 * (32-bit). SYS.dll's SYS_PIOThread polls bit 8 of bank 0 every 100 ms and
 * raises a fatal exception when it reads 0 twice, 10 ms apart. Here bit 8 is
 * a strapped INPUT level: it reads 1 in +0C from reset, is never latched,
 * acked or masked, and is not an interrupt source -- it stays out of
 * pending[], so +04 reads it 0 and the reader's rule selects +0C, where it
 * is 1. (Pending bit 8 would be inconsistent: +04 would then select +08.)
 * What the pin physically is on the board is Unknown (no manual chapter).
 */
#include "qemu/osdep.h"
#include "qemu/units.h"
#include "qemu/timer.h"
#include "hw/sysbus.h"
#include "hw/irq.h"
#include "qemu/error-report.h"
#include "migration/vmstate.h"
#include "migration/register.h"
#include "cpu.h"
#include "hw/boards.h"
#include "exec/address-spaces.h"
#include "sysemu/reset.h"
#include "sh7777.h"

#define SH7777_CMT_BASE 0xFFC08000
#define SH7777_CMT_SIZE 0x100
#define SH7777_INTC_BANKS 4
#define SH7777_INTC_BASE 0xFFC40000
#define SH7777_INTC_STRIDE 0x1000
#define SH7777_INTC_BANK_SIZE 0x10
/* the PIO view's one strap: bank 0 bit 8 (SYS.dll SYS_PIOThread's poll) */
#define SH7777_PIO_STRAP_BANK 0
#define SH7777_PIO_STRAP_BIT 8

typedef struct Sh7777IntcState Sh7777IntcState;

/* one bank's MMIO window. The handlers receive the window OFFSET (0..0xf),
 * so the guest address the window is mapped at travels in the opaque: from
 * the offset alone every bank decoded as bank 0 (the alias defect, card 07) */
typedef struct Sh7777IntcBank {
    Sh7777IntcState *s;
    hwaddr base;            /* the guest address of this window */
} Sh7777IntcBank;

struct Sh7777IntcState {
    /* bank[i] pending/mask bitmaps */
    uint32_t pending[SH7777_INTC_BANKS];
    uint32_t mask[SH7777_INTC_BANKS];
    /* live input levels (the PIO view): read in +0C, never latched, acked
     * or masked, never an interrupt source */
    uint32_t input[SH7777_INTC_BANKS];
    qemu_irq cpu_irq;
    Sh7777IntcBank bank[SH7777_INTC_BANKS];
};

typedef struct Sh7777CmtState {
    QEMUTimer *timer;
    Sh7777IntcState *intc;
    uint32_t regs[SH7777_CMT_SIZE / 4]; /* raw register file */
    uint32_t period_ns;
    int64_t last_tick;
    uint32_t irq_bit;    /* bank-0 pending bit for the CMT (provisional 0) */
    int irq_bank;
} Sh7777CmtState;

static Sh7777IntcState sh7777_intc;
static Sh7777CmtState sh7777_cmt;

int sh7777_trace(void)
{
    static int on = -1;
    if (on < 0) on = getenv("MMCS_TRACE_SH7777") != NULL;
    return on;
}

/* ---- CPU IRQ aggregation: assert while any unmasked pending ---- */
static void sh7777_intc_update(Sh7777IntcState *s)
{
    int level = 0;
    for (int i = 0; i < SH7777_INTC_BANKS; i++) {
        if (s->pending[i] & ~s->mask[i]) { level = 1; break; }
    }
    if (s->cpu_irq) qemu_set_irq(s->cpu_irq, level);
}

/* ---- CMT register file ---- */
static uint64_t sh7777_cmt_read(void *opaque, hwaddr addr, unsigned size)
{
    Sh7777CmtState *c = opaque;
    if (addr == 0xf4) {
        /* live up-counter since timer start, ~microsecond granularity */
        int64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
        return (uint32_t)((now - c->last_tick) / 1000);
    }
    if (addr / 4 < SH7777_CMT_SIZE / 4) {
        return c->regs[addr / 4];
    }
    return 0;
}

static void sh7777_cmt_tick(void *opaque)
{
    Sh7777CmtState *c = opaque;
    if (c->period_ns) {
        sh7777_intc.pending[c->irq_bank] |= (1u << c->irq_bit);
        sh7777_intc_update(&sh7777_intc);
        timer_mod(c->timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + c->period_ns);
    }
}

static void sh7777_cmt_write(void *opaque, hwaddr addr, uint64_t val, unsigned size)
{
    Sh7777CmtState *c = opaque;
    if (sh7777_trace()) {
        fprintf(stderr, "SH7777-CMT-W off=%03x val=%08x\n", (unsigned)addr, (unsigned)val);
    }
    if (addr / 4 < SH7777_CMT_SIZE / 4) {
        c->regs[addr / 4] = val;
    }
    /* Provisional start/stop semantics: any write to the "control" cluster
     * (0xC0..0xF0) re-arms the timer at a period derived from the written
     * value; zero stops. Tuned after seeing the OAL's real sequence. */
    if (addr >= 0xc0 && addr <= 0xf0) {
        if (val == 0) {
            c->period_ns = 0;
            timer_del(c->timer);
        } else {
            /* provisional: treat written value as a prescaler/count load;
             * default tick = 1ms until the OAL sequence is decoded */
            c->period_ns = 1000000;
            c->last_tick = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
            timer_mod(c->timer, c->last_tick + c->period_ns);
        }
    }
}

static const MemoryRegionOps sh7777_cmt_ops = {
    .read = sh7777_cmt_read,
    .write = sh7777_cmt_write,
    .endianness = DEVICE_NATIVE_ENDIAN,
    .valid.min_access_size = 1, .valid.max_access_size = 4,
};

/* ---- INTC banks ---- */
static uint32_t sh7777_intc_word(Sh7777IntcState *s, unsigned bank, hwaddr word)
{
    switch (word) {
    case 0x04: return s->pending[bank] & ~s->mask[bank];
    case 0x08: return s->mask[bank];
    /* the PIO view: the input levels ride in the pin-state register */
    case 0x0c: return s->pending[bank] | s->input[bank];
    default:   return 0;
    }
}

/* the bank index from the GUEST address (window base + offset) */
static unsigned sh7777_intc_bank_of(const Sh7777IntcBank *b, hwaddr addr)
{
    return (b->base + addr - SH7777_INTC_BASE) / SH7777_INTC_STRIDE;
}

static uint64_t sh7777_intc_read(void *opaque, hwaddr addr, unsigned size)
{
    Sh7777IntcBank *b = opaque;
    unsigned bank = sh7777_intc_bank_of(b, addr);
    /* narrow accesses arrive with their own size at their own address
     * (the vendor reader takes +08 as 16-bit halves): align to the word,
     * then take the addressed bytes */
    uint32_t r = sh7777_intc_word(b->s, bank, addr & ~3u);

    r = (r >> ((addr & 3u) * 8)) & MAKE_64BIT_MASK(0, size * 8);
    if (sh7777_trace()) {
        fprintf(stderr, "SH7777-INTC-R bank=%u off=%03x\n", bank, (unsigned)(addr & 0xfff));
    }
    return r;
}

static void sh7777_intc_write(void *opaque, hwaddr addr, uint64_t val, unsigned size)
{
    Sh7777IntcBank *b = opaque;
    Sh7777IntcState *s = b->s;
    unsigned bank = sh7777_intc_bank_of(b, addr);
    hwaddr word = addr & ~3u;
    /* the bytes this access covers, inside the word */
    uint64_t bytes = MAKE_64BIT_MASK(0, size * 8) << ((addr & 3u) * 8);

    val <<= (addr & 3u) * 8;
    if (sh7777_trace()) {
        fprintf(stderr, "SH7777-INTC-W bank=%u off=%03x val=%08x\n",
                bank, (unsigned)(addr & 0xfff), (unsigned)val);
    }
    switch (word) {
    case 0x08:
        s->mask[bank] = (uint32_t)((s->mask[bank] & ~bytes) | (val & bytes));
        break;
    case 0x0c: /* ack: clear pending bits written as 1 (an input level is
                * hardware's, not the guest's to clear) */
        s->pending[bank] &= ~(uint32_t)(val & bytes);
        break;
    default: break;
    }
    sh7777_intc_update(s);
}

static const MemoryRegionOps sh7777_intc_ops = {
    .read = sh7777_intc_read,
    .write = sh7777_intc_write,
    .endianness = DEVICE_NATIVE_ENDIAN,
    .impl.min_access_size = 1, .impl.max_access_size = 4,
};

static void sh7777_intc_reset(void *opaque)
{
    Sh7777IntcState *s = opaque;

    memset(s->pending, 0, sizeof s->pending);
    memset(s->mask, 0, sizeof s->mask);
    memset(s->input, 0, sizeof s->input);
    s->input[SH7777_PIO_STRAP_BANK] = 1u << SH7777_PIO_STRAP_BIT;
    sh7777_intc_update(s);
}

static const VMStateDescription vmstate_sh7777_intc = {
    .name = "sh7777-intc",
    .version_id = 1,
    .minimum_version_id = 1,
    .fields = (VMStateField[]) {
        VMSTATE_UINT32_ARRAY(pending, Sh7777IntcState, SH7777_INTC_BANKS),
        VMSTATE_UINT32_ARRAY(mask, Sh7777IntcState, SH7777_INTC_BANKS),
        VMSTATE_UINT32_ARRAY(input, Sh7777IntcState, SH7777_INTC_BANKS),
        VMSTATE_END_OF_LIST()
    }
};

/* the four bank windows (0x10 bytes each) at their guest addresses */
static void sh7777_intc_map_banks(unsigned prio)
{
    for (int b = 0; b < SH7777_INTC_BANKS; b++) {
        MemoryRegion *mr = g_new(MemoryRegion, 1);

        sh7777_intc.bank[b].s = &sh7777_intc;
        sh7777_intc.bank[b].base = SH7777_INTC_BASE + b * SH7777_INTC_STRIDE;
        memory_region_init_io(mr, NULL, &sh7777_intc_ops, &sh7777_intc.bank[b],
                              g_strdup_printf("sh7777.intc%d", b),
                              SH7777_INTC_BANK_SIZE);
        memory_region_add_subregion_overlap(get_system_memory(),
                                            sh7777_intc.bank[b].base, mr, prio);
    }
}

void sh7777_pio_init(void)
{
    memset(&sh7777_intc, 0, sizeof sh7777_intc);
    sh7777_intc_reset(&sh7777_intc);
    /* above the DTD carve's page-wide PIO stubs (MMCS_DTD, priority 1):
     * equal priority aborts at startup, lower would be shadowed (bit 8
     * back to 0, silently). DTD keeps 0x10..0xfff of every page */
    sh7777_intc_map_banks(2);
    qemu_register_reset(sh7777_intc_reset, &sh7777_intc);
    vmstate_register(NULL, 0, &vmstate_sh7777_intc, &sh7777_intc);
    fprintf(stderr, "MMCS: PIO banks at 0xFFC4x000 (env MMCS_PIO) -- bank 0 "
            "bit 8 reads 1 from reset in +0C; pending/mask unchanged\n");
}

/* ---- CPG at 0xFFE70000: OEMInit's clock-switch-to-533MHz handshake.
 * Writes divisors/ctrl at +0x800/+0x804, then polls +0x808 for the
 * PLL-lock bits (0xC0000000). Stub returned 0 = boot hang. We report
 * always-locked. */
static uint32_t sh7777_cpg_regs[0x1000 / 4];
static uint64_t sh7777_cpg_read(void *opaque, hwaddr addr, unsigned size)
{
    if (addr == 0x808) {
        return sh7777_cpg_regs[0x808 / 4] | 0xC0000000;  /* PLL locked */
    }
    if (addr / 4 < 0x1000 / 4) return sh7777_cpg_regs[addr / 4];
    return 0;
}
static void sh7777_cpg_write(void *opaque, hwaddr addr, uint64_t val, unsigned size)
{
    if (addr / 4 < 0x1000 / 4) sh7777_cpg_regs[addr / 4] = val;
}
static const MemoryRegionOps sh7777_cpg_ops = {
    .read = sh7777_cpg_read,
    .write = sh7777_cpg_write,
    .endianness = DEVICE_NATIVE_ENDIAN,
    .valid.min_access_size = 1, .valid.max_access_size = 4,
};

void sh7777_init(qemu_irq cpu_irq)
{
    MemoryRegion *mr;
    memset(&sh7777_intc, 0, sizeof sh7777_intc);
    memset(&sh7777_cmt, 0, sizeof sh7777_cmt);
    sh7777_intc.cpu_irq = cpu_irq;
    sh7777_cmt.intc = &sh7777_intc;
    sh7777_cmt.timer = timer_new_ns(QEMU_CLOCK_VIRTUAL, sh7777_cmt_tick, &sh7777_cmt);
    sh7777_cmt.irq_bit = 0;      /* provisional: bank0 bit0 = CMT tick */
    sh7777_cmt.irq_bank = 0;

    {
        MemoryRegion *cpg = g_new(MemoryRegion, 1);
        memory_region_init_io(cpg, NULL, &sh7777_cpg_ops, NULL,
                              "sh7777.cpg", 0x1000);
        /* overlaps the 0xFFE70000 unimplemented stub — replace it */
        memory_region_add_subregion_overlap(get_system_memory(),
                                            0xFFE70000, cpg, 1);
    }

    mr = g_new(MemoryRegion, 1);
    memory_region_init_io(mr, NULL, &sh7777_cmt_ops, &sh7777_cmt,
                          "sh7777.cmt", SH7777_CMT_SIZE);
    memory_region_add_subregion(get_system_memory(), SH7777_CMT_BASE, mr);

    /* each 0x10 window at its bank's address; the ops take the bank from
     * the window's guest address (sh7777_intc_map_banks) */
    sh7777_intc_map_banks(0);
}

