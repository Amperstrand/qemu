/*
 * MMCS fork (GPS lane, wave 2, 2026-12-03): the GPS receiver link at
 * 0xFFE4A000 -- a JRC block-transfer UART, lane-local model.
 *
 * Wave 1 (ef6f14a7ffa) modelled the channel as a SH-4A SCIF [I]. The
 * objdump decode of GPSLib.dll (GPSLIB-R16.00.02, sha256 36f3eccf...)
 * disproves that layout, so wave 2 replaces the byte FIFO with what the
 * driver actually does. Grades: [V] objdump, [I] inferred, [U] unknown;
 * the instruction cites live in the lane report (car-research,
 * docs/lane-reports/2026-12-03-gps-scif-model.md, "RECONCILIATION
 * (wave 2)").
 *
 * Register words at 0xFFE4A000 (GPSLib maps 24 B + 12 B at +0x20; the
 * kernel touches +0 and +0x10), all 32-bit accesses:
 *   +00 [V] bit16 TX go/busy: GPSLib sets it after queueing a block
 *          (0xc06cd038 <- 0xc06cd450) and refuses to send while it is
 *          set (0xc06cd054 <- 0xc06cd3c4); nothing clears it in software,
 *          so the device clears it when the transmission completes.
 *          bit17: kernel-managed -- set by the OAL entry of this channel
 *          (nk.exe 0x9080c244, modes 0 and 2), cleared by the channel ISR
 *          (0x9080c21c, mask 0xFFFDFFFF) as its ack, cleared by GPSLib at
 *          GPSCreate (0xc06ccf40). [I] interrupt enable; MMCS_GPS_IRQGATE=1
 *          gates the injected event on it.
 *          bit8 (0xc06ccf60), bits 0-3 (0xc06cd14c), bit26 (0xc06cd018),
 *          bit28 (0xc06cd164): stored control, no modelled effect.
 *   +04 [V] GPSLib writes 0xa5a50000 and rewrites it while waiting for
 *          +0c bits 0-1 == 01 (0xc06927c6..0xc06927de). [U] semantics.
 *   +08 [V] TX block type, low 16 bits (0xc06cd240, 0xc06cd27c).
 *   +0c [V] bits 0-1 read 01 (the GPSCreate wait; [U] silicon meaning).
 *          [V] bit16 is the gate of every receive (0xc06cd0e0 = +0c &
 *          0x10000 must be 1, 0xc06cd57c fails the copy) and the host
 *          itself clears it with a whole-word read-modify-write at the end
 *          of the copy (0xc06cd0c0(0), called at 0xc06cd56e) -- so it has
 *          to read 1 again before the next receive: the model keeps it at 1
 *          and ignores the bit in host writes. [I] The clear is still the
 *          host's "copied out" signal: it releases the RX bank. Bits 2, 3,
 *          4, 22, 23 are read by GPSLib (0xc06ccfd0 / 0xc06ccfb8 /
 *          0xc06ccfa0 / 0xc06cd0a8 / 0xc06cd084) and read 0 here [U].
 *   +10 kernel only: nk.exe 0x9080c244 mode 2 clears bit 1. Stored.
 *   +14 [V] bit31: set when a block lands, the GPSLib IST clears it first
 *          (0xc06cceb0(0) <- 0xc069d06c). The per-type pending bit is set
 *          with it and the receive WRAPPER clears it, each a whole-word
 *          RMW: bit0 = 0x278 B (0xc06cd2dc, mov #-2 at 0xc06cd2f0 -- the
 *          dispatcher 0xc069d730 routes bit0 to the RAW module 0xc06b8bac),
 *          bit1 = 0x240 B (0xc06cd330, mov #-3 -> the CMD module), bit2 =
 *          40 B (0xc06cd10c, mov #-5 -> the CMD module), bit5 = 32 B
 *          (0xc06cd378, mov #-33, serviced inside the IST). The device
 *          only raises these; it never clears them.
 *   +18..+27 [U] stored.
 *   +28 [V] the time base: GPSLib maps 0xFFE4A020/12 B and reads
 *          [base+8] (0xc069ec14), spinning while bit 31 is set, divides by
 *          818 (0xc069ec70) for the TX type-2 head word and its 1-s tick.
 *          [I] modelled as a free-running counter with bit 31 clear, at
 *          8180 Hz of virtual time (x / 818 = a 10 Hz tick); the rate is
 *          [U] (JRC report 12.3 g). Writes are ignored. A stored zero
 *          (the wave-2/3 model) freezes the library's time: every TX type-2
 *          head word would carry 0.
 *   +2c..+2f [U] stored.
 *
 * Block RAM at 0xFFE4A400, 0x800 bytes [V]: one TX bank at +0x000 and one
 * RX bank at +0x400 (0xc06cd4e2 / 0xc06cd504), each laid out as
 * u32 LE type | u8 0 | u8 xor of the payload | u16 LE length | payload
 * at +8 (length a multiple of 4). The RX bank is busy from a landing until
 * the host has both cleared +0c bit16 (the end of the copy) and cleared the
 * block's pending bit (the receive wrapper, after the copy): a block that
 * lands while it is busy is dropped and reported -- there is no second
 * bank to hold it, and a pending bit raised between the host's read and
 * its store would be erased (JRC report 4.1 / 12.3 l).
 *
 * Interrupt: HookInterrupt id 91 -> INTEVT 0xD60, handler nk.exe
 * 0x9080c21c, which returns the sysintr the kernel init sets to 42 (the
 * value GPS.dll passes to GPSCreate). Injected on every rising edge of
 * the "irq" GPIO: a block landing (level held while +14 bit31 is set) and
 * a TX completion (one shot). MMCS_GPS_EVT=0 disables injection.
 * Level semantics (wave 3, live runs 2026-12-03): the fork's single INTEVT
 * cell cannot hold a pending event -- the 1 ms tick injector overwrites an
 * unconsumed >= 0x400 event, and a live boot lost a one-shot 0xD60 this way
 * (taken on a second boot). A line the guest has not cleared is therefore
 * re-asserted every MMCS_GPS_REASSERT ms until the level drops.
 *
 * Env (default OFF -- the default boot never creates the device):
 *   MMCS_GPS=1            create the device
 *   MMCS_GPS_EVT=0xNNN    injected EVT (default 0xd60, 0 = never inject)
 *   MMCS_GPS_IRQGATE=1    inject only while +00 bit17 is set
 *   MMCS_GPS_TRACE=1      log MMIO access: the first 512 lines in full,
 *                         then one line in 64 (the budget and the
 *                         suppressed count are in mmcs_gps_status)
 *   MMCS_GPS_REASSERT=<ms> level semantics: while the irq line is high
 *                         (a landed block not acked, a TX in flight) the
 *                         EVT is asserted again every <ms> of virtual time
 *                         (default 10; 0 = one shot per rising edge)
 *
 * HMP:
 *   mmcs_gps_payload <hex>        stage RX payload bytes (max 0x3f8)
 *   mmcs_gps_block <type> [hex]   land an RX block (hex, else the staged
 *                                 bytes) -- the transport seam
 *   mmcs_gps_status               registers, line, injection, RX / TX and
 *                                 trace counters (no landing needed)
 *   mmcs_gps_tx [list]            the last block the guest transmitted
 *                                 (header + payload, hex), or one line per
 *                                 kept block (the last 16) -- the
 *                                 guest -> host direction, which stderr
 *                                 only summarised before
 *   mmcs_gps_rx [staged]          the RX bank as the device holds it
 *                                 (header + payload, hex), or the staging
 *                                 buffer -- for host-side loops that have
 *                                 no guest to copy the block out
 */

#include "qemu/osdep.h"
#include "hw/sh4/sh7777.h"
#include "cpu.h"
#include "qemu/timer.h"
#include "hw/irq.h"
#include "hw/sysbus.h"
#include "qapi/error.h"
#include "qapi/qmp/qdict.h"
#include "qemu/cutils.h"
#include "monitor/hmp.h"
#include "monitor/monitor.h"

#define MMCS_GPS_BASE        0xFFE4A000
#define MMCS_GPS_WIN         0x30
#define MMCS_GPS_RAM_BASE    0xFFE4A400
#define MMCS_GPS_BANK        0x400
#define MMCS_GPS_RAM_SIZE    (2 * MMCS_GPS_BANK)
#define MMCS_GPS_HDR         8
#define MMCS_GPS_PAYLOAD_MAX (MMCS_GPS_BANK - MMCS_GPS_HDR)
#define MMCS_GPS_TX_USECS    50
#define MMCS_GPS_REASSERT_MS 10
#define MMCS_GPS_TRACE_MAX    512u    /* full-detail MMIO trace lines */
#define MMCS_GPS_TRACE_EVERY  64u     /* ... then one line in this many */
#define MMCS_GPS_TX_KEEP      16u     /* transmitted blocks kept for HMP */

/* +00 */
#define CTRL_TXGO    0x00010000u
#define CTRL_IEN     0x00020000u
/* +0c */
#define STAT_READY   0x00000001u
#define STAT_RXV     0x00010000u
#define STAT_DEV_MASK (3u | STAT_RXV)    /* the bits the host cannot write */
#define STAT_DEV_VAL  (STAT_READY | STAT_RXV)
/* +14 */
#define FLAG_LANDED  0x80000000u
/* +28 */
#define TIMEBASE_HZ  8180u

/* the L13-proven EVT injector, implemented in mmcs.c */
void mmcs_inject_evt(uint32_t evt);

#define TYPE_MMCS_GPS "mmcs-gps"
OBJECT_DECLARE_SIMPLE_TYPE(MmcsGpsState, MMCS_GPS)

/* what the guest transmitted: header + payload as the driver wrote them
 * into the TX bank, kept for mmcs_gps_tx */
typedef struct MmcsGpsTxLog {
    uint8_t buf[MMCS_GPS_BANK];
    uint16_t kept;
    uint16_t len;
    uint32_t type;
    bool ok;
} MmcsGpsTxLog;

struct MmcsGpsState {
    SysBusDevice parent_obj;
    MemoryRegion iomem;
    MemoryRegion ram;
    qemu_irq irq;
    QEMUTimer *txdone;
    QEMUTimer *reassert;

    uint32_t reg[MMCS_GPS_WIN / 4];
    uint8_t stage[MMCS_GPS_PAYLOAD_MAX];
    unsigned staged;

    uint32_t evt;
    unsigned reassert_ms;
    bool gate;
    bool trace;
    bool level;

    unsigned long tx_blocks, tx_bad, rx_landed, rx_dropped, injected;
    MmcsGpsTxLog txlog[MMCS_GPS_TX_KEEP];

    /* the RX bank's state: a block is held from its landing until the host
     * has copied it out (its +0c bit16 clear) AND its receive wrapper has
     * cleared the pending bit the landing raised */
    bool rxv;
    uint32_t rx_flag;

    /* MMIO trace budget: every access is counted, only some are printed */
    unsigned long mmio_seen, mmio_traced, mmio_suppressed;
};

static MmcsGpsState *mmcs_gps_dev;

/* [V] +14 pending bit per block length = the bit the receive wrapper of
 * that size clears (0xc06cd2dc / 0xc06cd330 / 0xc06cd10c / 0xc06cd378);
 * 0 = no flag modelled */
static uint32_t mmcs_gps_size_flag(unsigned len)
{
    switch (len) {
    case 0x278:
        return 0x1u;
    case 0x240:
        return 0x2u;
    case 40:
        return 0x4u;
    case 32:
        return 0x20u;
    default:
        return 0;
    }
}

/* the RX bank cannot take a block: the host has not finished with the
 * last one */
static bool mmcs_gps_bank_busy(MmcsGpsState *s)
{
    return s->rxv || (s->reg[0x14 / 4] & s->rx_flag) != 0;
}

/* why the RX bank is busy, for the drop report and mmcs_gps_status */
static const char *mmcs_gps_bank_state(MmcsGpsState *s)
{
    if (s->rxv && (s->reg[0x14 / 4] & s->rx_flag) != 0) {
        return "held, pending bit up";
    }
    if (s->rxv) {
        return "held (the host has not cleared +0c bit16)";
    }
    if (s->reg[0x14 / 4] & s->rx_flag) {
        return "pending bit up (the receive wrapper has not run)";
    }
    return "free";
}

/* [I] +28: a free-running counter, bit 31 clear, on the virtual clock */
static uint32_t mmcs_gps_timebase(MmcsGpsState *s)
{
    uint64_t ticks = muldiv64(qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL),
                              TIMEBASE_HZ, 1000000000u);

    return (uint32_t)(ticks & 0x7fffffffu);
}

/* what a read of +0c shows: bits 0-1 = 01, bit 16 = 1, the rest stored */
static uint32_t mmcs_gps_stat(MmcsGpsState *s)
{
    return (s->reg[0x0c / 4] & ~STAT_DEV_MASK) | STAT_DEV_VAL;
}

static void mmcs_gps_assert(MmcsGpsState *s)
{
    if (s->evt && (!s->gate || (s->reg[0x00 / 4] & CTRL_IEN))) {
        mmcs_inject_evt(s->evt);
        s->injected++;
    }
}

/* the line is still high: a real level-triggered source would keep the
 * INTC request pending, so the event is asserted again (and re-armed) */
static void mmcs_gps_reassert_cb(void *opaque)
{
    MmcsGpsState *s = opaque;

    if (s->level) {
        mmcs_gps_assert(s);
        timer_mod(s->reassert, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) +
                  (uint64_t)s->reassert_ms * 1000000);
    }
}

static void mmcs_gps_update_irq(MmcsGpsState *s)
{
    int level = !!(s->reg[0x14 / 4] & FLAG_LANDED) ||
                !!(s->reg[0x00 / 4] & CTRL_TXGO);

    if (level && !s->level) {
        mmcs_gps_assert(s);
    }
    if (level && s->reassert_ms && s->evt &&
        (!s->gate || (s->reg[0x00 / 4] & CTRL_IEN))) {
        timer_mod(s->reassert, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) +
                  (uint64_t)s->reassert_ms * 1000000);
    } else {
        timer_del(s->reassert);
    }
    s->level = level;
    qemu_set_irq(s->irq, level);
}

static uint8_t *mmcs_gps_ram(MmcsGpsState *s)
{
    return memory_region_get_ram_ptr(&s->ram);
}

static uint8_t mmcs_gps_xor(const uint8_t *p, unsigned n)
{
    uint8_t x = 0;

    while (n--) {
        x ^= *p++;
    }
    return x;
}

/* the guest set +00 bit16: decode the TX bank and let the transmission
 * complete on the virtual clock */
static void mmcs_gps_tx(MmcsGpsState *s)
{
    const uint8_t *ram = mmcs_gps_ram(s);
    uint32_t type = ldl_le_p(ram);
    unsigned len = lduw_le_p(ram + 6);
    MmcsGpsTxLog *log;
    bool ok = (len & 3) == 0 && len <= MMCS_GPS_PAYLOAD_MAX &&
              mmcs_gps_xor(ram + MMCS_GPS_HDR, len) == ram[5];

    s->tx_blocks++;
    if (!ok) {
        s->tx_bad++;
    }
    if (s->tx_blocks <= 16 || (s->tx_blocks & 0xff) == 0) {
        fprintf(stderr, "MMCS-GPS: TX block type=%u len=%u csum=%s "
                "(%lu blocks, %lu bad so far)\n",
                type, len, ok ? "ok" : "bad",
                s->tx_blocks, s->tx_bad);
    }
    log = &s->txlog[(s->tx_blocks - 1) % MMCS_GPS_TX_KEEP];
    log->kept = len <= MMCS_GPS_PAYLOAD_MAX ? MMCS_GPS_HDR + len : MMCS_GPS_HDR;
    memcpy(log->buf, ram, log->kept);
    log->type = type;
    log->len = len;
    log->ok = ok;
    timer_mod(s->txdone, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) +
              MMCS_GPS_TX_USECS * 1000);
}

static void mmcs_gps_txdone_cb(void *opaque)
{
    MmcsGpsState *s = opaque;

    s->reg[0x00 / 4] &= ~CTRL_TXGO;
    mmcs_gps_update_irq(s);
}

/* the MMIO trace, on a budget: a line the guest never acks is re-asserted
 * for as long as it sits there (24,213 lines in 15 s of a live boot), so
 * the detail is limited and the rest is counted for mmcs_gps_status */
static void mmcs_gps_traced(MmcsGpsState *s, const char *fmt, ...)
    G_GNUC_PRINTF(2, 3);

static void mmcs_gps_traced(MmcsGpsState *s, const char *fmt, ...)
{
    va_list ap;

    s->mmio_seen++;
    if (!s->trace) {
        return;
    }
    if (s->mmio_traced >= MMCS_GPS_TRACE_MAX &&
        s->mmio_seen % MMCS_GPS_TRACE_EVERY != 0) {
        s->mmio_suppressed++;
        return;
    }
    va_start(ap, fmt);
    fprintf(stderr, "MMCS-GPS: ");
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    /* who touched the door (GPS lane, wave 8, 2026-12-04): the vCPU's pc
     * (exact only at a TB start in this translator), its live return
     * register and SR.  Its own line, without the "MMCS-GPS" tag, so the
     * runners' line counts do not move.  A host-side access prints none. */
    if (current_cpu) {
        CPUSH4State *env = &SUPERH_CPU(current_cpu)->env;

        fprintf(stderr, "        @pc=%08x pr=%08x sr=%08x\n",
                env->pc, env->pr, (uint32_t)cpu_read_sr(env));
    }
    s->mmio_traced++;
}

static uint64_t mmcs_gps_read(void *opaque, hwaddr offs, unsigned size)
{
    MmcsGpsState *s = opaque;
    uint32_t r = 0;

    if (offs < MMCS_GPS_WIN) {
        /* narrow accesses arrive with their own size at their own
         * address: align to the word, then take the addressed bytes */
        hwaddr word = offs & ~3u;

        r = s->reg[word >> 2];
        if (word == 0x0c) {
            r = mmcs_gps_stat(s);
        } else if (word == 0x28) {
            r = mmcs_gps_timebase(s);
        }
        r = (r >> ((offs & 3u) * 8)) & MAKE_64BIT_MASK(0, size * 8);
    }
    mmcs_gps_traced(s, "read  %02x:%d -> %08x\n",
                    (unsigned)offs, size, r);
    return r;
}

static void mmcs_gps_write(void *opaque, hwaddr offs, uint64_t val,
                           unsigned size)
{
    MmcsGpsState *s = opaque;
    hwaddr word = offs & ~3u;
    uint64_t mask = ~0ull;
    uint32_t old;

    if (offs >= MMCS_GPS_WIN) {
        return;
    }
    if (size < 4) {
        mask = MAKE_64BIT_MASK(0, size * 8) << ((offs & 3u) * 8);
        val <<= (offs & 3u) * 8;
    }
    old = s->reg[word >> 2];
    if (word == 0x0c) {
        old = mmcs_gps_stat(s);
    }
    val = (old & ~mask) | (val & mask);
    mmcs_gps_traced(s, "write %02x:%d <- %08x (word %08x)\n",
                    (unsigned)offs, size, (uint32_t)(val & mask),
                    (uint32_t)val);
    s->reg[word >> 2] = val;
    switch (word) {
    case 0x00:
        if ((val & CTRL_TXGO) && !(old & CTRL_TXGO)) {
            mmcs_gps_tx(s);
        }
        break;
    case 0x0c:
        /* bits 0-1 and bit 16 are the device's, not the guest's: bit 16
         * reads 1 again before the next receive. The guest's clear is its
         * "block copied out": it releases the RX bank. */
        s->reg[word >> 2] = mmcs_gps_stat(s);
        if (!(val & STAT_RXV)) {
            s->rxv = false;
        }
        break;
    case 0x28:
        /* a counter: what the guest writes bounces back as the count */
        s->reg[word >> 2] = mmcs_gps_timebase(s);
        break;
    default:
        break;
    }
    mmcs_gps_update_irq(s);
}

static const MemoryRegionOps mmcs_gps_ops = {
    .read = mmcs_gps_read,
    .write = mmcs_gps_write,
    .endianness = DEVICE_NATIVE_ENDIAN,
    .impl = {
        .min_access_size = 1,
        .max_access_size = 4,
    },
};

static void mmcs_gps_reset(DeviceState *dev)
{
    MmcsGpsState *s = MMCS_GPS(dev);

    memset(s->reg, 0, sizeof(s->reg));
    s->reg[0x0c / 4] = STAT_DEV_VAL;
    s->rxv = false;
    s->rx_flag = 0;
    s->level = false;
    if (s->txdone) {
        timer_del(s->txdone);
    }
    if (s->reassert) {
        timer_del(s->reassert);
    }
    if (s->irq) {
        qemu_set_irq(s->irq, 0);
    }
}

static void mmcs_gps_realize(DeviceState *dev, Error **errp)
{
    MmcsGpsState *s = MMCS_GPS(dev);

    memory_region_init_io(&s->iomem, OBJECT(s), &mmcs_gps_ops, s,
                          TYPE_MMCS_GPS, MMCS_GPS_WIN);
    sysbus_init_mmio(SYS_BUS_DEVICE(s), &s->iomem);
    memory_region_init_ram(&s->ram, OBJECT(s), "mmcs-gps-ram",
                           MMCS_GPS_RAM_SIZE, &error_fatal);
    sysbus_init_mmio(SYS_BUS_DEVICE(s), &s->ram);
    qdev_init_gpio_out_named(DEVICE(s), &s->irq, "irq", 1);
    s->txdone = timer_new_ns(QEMU_CLOCK_VIRTUAL, mmcs_gps_txdone_cb, s);
    s->reassert = timer_new_ns(QEMU_CLOCK_VIRTUAL, mmcs_gps_reassert_cb, s);
}

static void mmcs_gps_class_init(ObjectClass *oc, void *data)
{
    DeviceClass *dc = DEVICE_CLASS(oc);

    dc->desc = "MMCS GPS receiver block UART (0xFFE4A000 + 0xFFE4A400)";
    dc->realize = mmcs_gps_realize;
    dc->reset = mmcs_gps_reset;
    /* created only by the MMCS machine's MMCS_GPS gate */
    dc->user_creatable = false;
}

static const TypeInfo mmcs_gps_info = {
    .name = TYPE_MMCS_GPS,
    .parent = TYPE_SYS_BUS_DEVICE,
    .instance_size = sizeof(MmcsGpsState),
    .class_init = mmcs_gps_class_init,
};

static void mmcs_gps_register_types(void)
{
    type_register_static(&mmcs_gps_info);
}

type_init(mmcs_gps_register_types)

static uint32_t mmcs_gps_evt_from_env(void)
{
    const char *e = getenv("MMCS_GPS_EVT");
    char *end;
    unsigned long v;

    if (!e || !*e) {
        return 0xd60;
    }
    v = strtoul(e, &end, 0);
    if (end == e) {
        v = strtoul(e, &end, 16);
    }
    return (uint32_t)v;
}

void mmcs_gps_init(void)
{
    DeviceState *dev;
    MmcsGpsState *s;
    const char *e;

    dev = qdev_new(TYPE_MMCS_GPS);
    sysbus_realize_and_unref(SYS_BUS_DEVICE(dev), &error_fatal);
    sysbus_mmio_map(SYS_BUS_DEVICE(dev), 0, MMCS_GPS_BASE);
    sysbus_mmio_map(SYS_BUS_DEVICE(dev), 1, MMCS_GPS_RAM_BASE);
    s = MMCS_GPS(dev);
    mmcs_gps_dev = s;
    s->evt = mmcs_gps_evt_from_env();
    s->gate = getenv("MMCS_GPS_IRQGATE") != NULL;
    s->trace = getenv("MMCS_GPS_TRACE") != NULL;
    e = getenv("MMCS_GPS_REASSERT");
    if (e && *e) {
        s->reassert_ms = (unsigned)strtoul(e, NULL, 0);
    } else {
        s->reassert_ms = MMCS_GPS_REASSERT_MS;
    }

    fprintf(stderr, "MMCS: GPS armed -- block UART @0x%08x, RAM "
            "0x%08x+0x%x, evt=%03x reassert=%ums%s%s -- mmcs_gps_block HMP "
            "verb live\n",
            MMCS_GPS_BASE, MMCS_GPS_RAM_BASE, MMCS_GPS_RAM_SIZE, s->evt,
            s->reassert_ms, s->gate ? " irq-gate" : "", s->trace ? " trace" : "");
}

/* the transport seam's hex parser (optional single spaces between the
 * bytes). Mirrors hmp_mmcs_frame on purpose -- not factored out so this
 * lane touches no shared code. Returns the byte count, -1 on bad hex. */
static int mmcs_gps_hex(const char *hex, uint8_t *out, unsigned max)
{
    unsigned n = 0;

    while (*hex && n < max) {
        unsigned b;

        while (*hex == ' ') {
            hex++;
        }
        if (!*hex) {
            break;
        }
        if (sscanf(hex, "%2x", &b) != 1) {
            return -1;
        }
        out[n++] = (uint8_t)b;
        hex += 2;
    }
    while (*hex == ' ') {
        hex++;
    }
    return *hex ? -1 : (int)n;
}

/* land one RX block: header + payload into the RX bank, +14 bit31 and the
 * size flag, and the interrupt edge. The bank must be free: the host has
 * to have cleared +0c bit16 (its copy is done) AND the pending bit of the
 * block before it (its receive wrapper ran) -- else the block drops. */
static int mmcs_gps_land(MmcsGpsState *s, uint32_t type,
                         const uint8_t *payload, unsigned len)
{
    uint8_t *bank;

    if (len == 0 || (len & 3) || len > MMCS_GPS_PAYLOAD_MAX) {
        return -2;
    }
    if (mmcs_gps_bank_busy(s)) {
        s->rx_dropped++;
        if (s->rx_dropped <= 8 || (s->rx_dropped & 0x3ff) == 0) {
            fprintf(stderr, "MMCS-GPS: RX bank busy -- block type=%u "
                    "len=%u dropped (%lu dropped so far; bank: %s)\n",
                    type, len, s->rx_dropped, mmcs_gps_bank_state(s));
        }
        return -1;
    }
    bank = mmcs_gps_ram(s) + MMCS_GPS_BANK;
    stl_le_p(bank, type);
    bank[4] = 0;
    bank[5] = mmcs_gps_xor(payload, len);
    stw_le_p(bank + 6, len);
    memcpy(bank + MMCS_GPS_HDR, payload, len);
    s->rx_flag = mmcs_gps_size_flag(len);
    s->reg[0x14 / 4] |= FLAG_LANDED | s->rx_flag;
    s->rxv = true;
    s->rx_landed++;
    mmcs_gps_update_irq(s);
    return 0;
}

void hmp_mmcs_gps_payload(Monitor *mon, const QDict *qdict)
{
    const char *hex = qdict_get_str(qdict, "hex");
    MmcsGpsState *s = mmcs_gps_dev;
    uint8_t buf[MMCS_GPS_PAYLOAD_MAX];
    int n;

    if (!s) {
        monitor_printf(mon, "mmcs_gps_payload: GPS link not armed "
                       "(boot with MMCS_GPS=1)\n");
        return;
    }
    n = mmcs_gps_hex(hex, buf, sizeof(buf));
    if (n < 0) {
        monitor_printf(mon, "mmcs_gps_payload: bad hex\n");
        return;
    }
    if (s->staged + n > sizeof(s->stage)) {
        monitor_printf(mon, "mmcs_gps_payload: staging full (%u B staged, "
                       "%d B refused)\n", s->staged, n);
        return;
    }
    memcpy(s->stage + s->staged, buf, n);
    s->staged += n;
    monitor_printf(mon, "mmcs_gps_payload: %d B staged (%u B total)\n",
                   n, s->staged);
}

void hmp_mmcs_gps_block(Monitor *mon, const QDict *qdict)
{
    uint32_t type = (uint32_t)qdict_get_int(qdict, "type");
    const char *hex = qdict_get_try_str(qdict, "hex");
    MmcsGpsState *s = mmcs_gps_dev;
    uint8_t buf[MMCS_GPS_PAYLOAD_MAX];
    const uint8_t *payload;
    unsigned len;
    int rc;

    if (!s) {
        monitor_printf(mon, "mmcs_gps_block: GPS link not armed "
                       "(boot with MMCS_GPS=1)\n");
        return;
    }
    if (hex) {
        rc = mmcs_gps_hex(hex, buf, sizeof(buf));
        if (rc <= 0) {
            monitor_printf(mon, "mmcs_gps_block: %s\n",
                           rc < 0 ? "bad hex" : "no bytes");
            return;
        }
        payload = buf;
        len = rc;
    } else {
        if (s->staged == 0) {
            monitor_printf(mon, "mmcs_gps_block: no bytes (nothing staged; "
                           "mmcs_gps_payload first)\n");
            return;
        }
        payload = s->stage;
        len = s->staged;
    }
    rc = mmcs_gps_land(s, type, payload, len);
    if (rc == 0 && hex == NULL) {
        s->staged = 0;      /* the staged bytes now live in the bank */
    }
    monitor_printf(mon, "mmcs_gps_block: type=%u len=%u flag=%#x -- %s "
                   "(status=%#010x flags=%#010x irq=%d inj=%lu "
                   "landed=%lu dropped=%lu bank=%s)\n",
                   type, len, mmcs_gps_size_flag(len),
                   rc == 0 ? "landed" : rc == -1 ? "DROPPED (bank busy)" :
                   "REFUSED (length must be 4..0x3f8, a multiple of 4)",
                   mmcs_gps_stat(s), s->reg[0x14 / 4],
                   s->level, s->injected, s->rx_landed, s->rx_dropped,
                   mmcs_gps_bank_state(s));
}

/* 32 bytes per line, offset in front -- the shape the qtests grep */
static void mmcs_gps_dump(Monitor *mon, const uint8_t *b, unsigned n)
{
    unsigned i, j;

    for (i = 0; i < n; i += 32) {
        monitor_printf(mon, "  %04x:", i);
        for (j = i; j < i + 32 && j < n; j++) {
            monitor_printf(mon, " %02x", b[j]);
        }
        monitor_printf(mon, "\n");
    }
}

/* the model's state without having to land a block to see a reply */
void hmp_mmcs_gps_status(Monitor *mon, const QDict *qdict)
{
    MmcsGpsState *s = mmcs_gps_dev;

    if (!s) {
        monitor_printf(mon, "mmcs_gps_status: GPS link not armed "
                       "(boot with MMCS_GPS=1)\n");
        return;
    }
    monitor_printf(mon, "mmcs_gps_status: evt=%03x reassert=%ums irq-gate=%s "
                   "trace=%s | irq=%d inj=%lu | +00=%08x +04=%08x +08=%08x "
                   "+0c=%08x +14=%08x +28=%08x | staged=%u rx: landed=%lu "
                   "dropped=%lu tx: blocks=%lu bad=%lu | mmio: "
                   "seen=%lu traced=%lu suppressed=%lu bank=%s\n",
                   s->evt, s->reassert_ms, s->gate ? "on" : "off",
                   s->trace ? "on" : "off", s->level, s->injected,
                   s->reg[0x00 / 4], s->reg[0x04 / 4], s->reg[0x08 / 4],
                   mmcs_gps_stat(s), s->reg[0x14 / 4], mmcs_gps_timebase(s),
                   s->staged, s->rx_landed, s->rx_dropped, s->tx_blocks,
                   s->tx_bad, s->mmio_seen, s->mmio_traced,
                   s->mmio_suppressed, mmcs_gps_bank_state(s));
}

/* the guest -> host direction: what the driver put into the TX bank */
void hmp_mmcs_gps_tx(Monitor *mon, const QDict *qdict)
{
    const char *which = qdict_get_try_str(qdict, "which");
    MmcsGpsState *s = mmcs_gps_dev;
    const MmcsGpsTxLog *b;
    unsigned long first, i;

    if (!s) {
        monitor_printf(mon, "mmcs_gps_tx: GPS link not armed "
                       "(boot with MMCS_GPS=1)\n");
        return;
    }
    if (s->tx_blocks == 0) {
        monitor_printf(mon, "mmcs_gps_tx: no block transmitted yet\n");
        return;
    }
    first = s->tx_blocks > MMCS_GPS_TX_KEEP ? s->tx_blocks - MMCS_GPS_TX_KEEP : 0;
    if (which && strcmp(which, "list") == 0) {
        monitor_printf(mon, "mmcs_gps_tx: %lu block(s) transmitted, "
                       "last %lu kept:\n", s->tx_blocks, s->tx_blocks - first);
        for (i = first; i < s->tx_blocks; i++) {
            b = &s->txlog[i % MMCS_GPS_TX_KEEP];
            monitor_printf(mon, "  #%lu type=%u len=%u csum=%s (%u B kept)\n",
                           i + 1, b->type, b->len, b->ok ? "ok" : "bad",
                           b->kept);
        }
        return;
    }
    b = &s->txlog[(s->tx_blocks - 1) % MMCS_GPS_TX_KEEP];
    monitor_printf(mon, "mmcs_gps_tx: #%lu type=%u len=%u csum=%s -- %u B "
                   "kept (of %lu block(s))\n", s->tx_blocks, b->type, b->len,
                   b->ok ? "ok" : "bad", b->kept, s->tx_blocks);
    mmcs_gps_dump(mon, b->buf, b->kept);
}

/* the host -> guest direction as it sits in the RX bank, or the staging
 * buffer: what a guest's receive would copy out */
void hmp_mmcs_gps_rx(Monitor *mon, const QDict *qdict)
{
    const char *which = qdict_get_try_str(qdict, "which");
    MmcsGpsState *s = mmcs_gps_dev;
    const uint8_t *bank;
    unsigned len;

    if (!s) {
        monitor_printf(mon, "mmcs_gps_rx: GPS link not armed "
                       "(boot with MMCS_GPS=1)\n");
        return;
    }
    if (which && strcmp(which, "staged") == 0) {
        monitor_printf(mon, "mmcs_gps_rx: %u B staged (for the next "
                       "mmcs_gps_block without hex):\n", s->staged);
        mmcs_gps_dump(mon, s->stage, s->staged);
        return;
    }
    bank = mmcs_gps_ram(s) + MMCS_GPS_BANK;
    len = lduw_le_p(bank + 6);
    monitor_printf(mon, "mmcs_gps_rx: bank %s -- type=%u xor=%02x len=%u\n",
                   s->rx_landed == 0 ? "never written" :
                   mmcs_gps_bank_busy(s) ? "LANDED (not consumed)" :
                   "free (last block consumed; its bytes are kept)",
                   ldl_le_p(bank), bank[5], len);
    if (len > MMCS_GPS_PAYLOAD_MAX || (len & 3) || len == 0) {
        monitor_printf(mon, "  (not a block's length: header only)\n");
        len = 0;
    }
    mmcs_gps_dump(mon, bank, MMCS_GPS_HDR + len);
}
