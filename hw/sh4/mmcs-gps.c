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
 *   +0c [V] bits 0-1 read 01 (the GPSCreate wait; [U] silicon meaning),
 *          bit16 RX data-valid: set when a block lands, cleared by GPSLib
 *          after the copy (0xc06cd0c0 <- 0xc06cd56e). Bits 2, 3, 4, 22,
 *          23 are read by GPSLib (0xc06ccfd0 / 0xc06ccfb8 / 0xc06ccfa0 /
 *          0xc06cd0a8 / 0xc06cd084) and read 0 here [U].
 *   +10 kernel only: nk.exe 0x9080c244 mode 2 clears bit 1. Stored.
 *   +14 [V] bit31: set when a block lands, the GPSLib IST clears it
 *          (0xc06cceb0 <- 0xc069d06c). bit5: the IST reads it and calls
 *          the 32-byte receive (0xc06cd378); bits 1 and 2 are cleared by
 *          the 0x278- and 0x240-byte receives (0xc06cd2dc / 0xc06cd330).
 *          [I] bits 1 / 2 / 5 = "a 0x278 / 0x240 / 32-byte block is
 *          pending".
 *   +18..+2f [U] stored.
 *
 * Block RAM at 0xFFE4A400, 0x800 bytes [V]: one TX bank at +0x000 and one
 * RX bank at +0x400 (0xc06cd4e2 / 0xc06cd504), each laid out as
 * u32 LE type | u8 0 | u8 xor of the payload | u16 LE length | payload
 * at +8 (length a multiple of 4). A block that lands while the RX bank is
 * still valid (+0c bit16 set) is dropped and reported: there is no second
 * bank to hold it.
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
 *   MMCS_GPS_TRACE=1      log every MMIO access
 *   MMCS_GPS_REASSERT=<ms> level semantics: while the irq line is high
 *                         (a landed block not acked, a TX in flight) the
 *                         EVT is asserted again every <ms> of virtual time
 *                         (default 10; 0 = one shot per rising edge)
 *
 * HMP:
 *   mmcs_gps_payload <hex>        stage RX payload bytes (max 0x3f8)
 *   mmcs_gps_block <type> [hex]   land an RX block (hex, else the staged
 *                                 bytes) -- the transport seam
 */

#include "qemu/osdep.h"
#include "hw/sh4/sh7777.h"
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

/* +00 */
#define CTRL_TXGO    0x00010000u
#define CTRL_IEN     0x00020000u
/* +0c */
#define STAT_READY   0x00000001u
#define STAT_RXV     0x00010000u
/* +14 */
#define FLAG_LANDED  0x80000000u

/* the L13-proven EVT injector, implemented in mmcs.c */
void mmcs_inject_evt(uint32_t evt);

#define TYPE_MMCS_GPS "mmcs-gps"
OBJECT_DECLARE_SIMPLE_TYPE(MmcsGpsState, MMCS_GPS)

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
};

static MmcsGpsState *mmcs_gps_dev;

/* [I] +14 size flag per block length; 0 = no flag modelled */
static uint32_t mmcs_gps_size_flag(unsigned len)
{
    switch (len) {
    case 0x278:
        return 0x2u;
    case 0x240:
        return 0x4u;
    case 32:
        return 0x20u;
    default:
        return 0;
    }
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
    timer_mod(s->txdone, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) +
              MMCS_GPS_TX_USECS * 1000);
}

static void mmcs_gps_txdone_cb(void *opaque)
{
    MmcsGpsState *s = opaque;

    s->reg[0x00 / 4] &= ~CTRL_TXGO;
    mmcs_gps_update_irq(s);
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
            r = (r & ~3u) | STAT_READY;
        }
        r = (r >> ((offs & 3u) * 8)) & MAKE_64BIT_MASK(0, size * 8);
    }
    if (s->trace) {
        fprintf(stderr, "MMCS-GPS: read  %02x:%d -> %08x\n",
                (unsigned)offs, size, r);
    }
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
        old = (old & ~3u) | STAT_READY;
    }
    val = (old & ~mask) | (val & mask);
    if (s->trace) {
        fprintf(stderr, "MMCS-GPS: write %02x:%d <- %08x (word %08x)\n",
                (unsigned)offs, size, (uint32_t)(val & mask), (uint32_t)val);
    }
    s->reg[word >> 2] = val;
    switch (word) {
    case 0x00:
        if ((val & CTRL_TXGO) && !(old & CTRL_TXGO)) {
            mmcs_gps_tx(s);
        }
        break;
    case 0x0c:
        /* bits 0-1 are the device's, not the guest's */
        s->reg[word >> 2] = (val & ~3u) | STAT_READY;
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
    s->reg[0x0c / 4] = STAT_READY;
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
 * size flag, +0c bit16, and the interrupt edge. A still-valid bank
 * (+0c bit16 set -- the guest has not consumed it) makes the block drop. */
static int mmcs_gps_land(MmcsGpsState *s, uint32_t type,
                         const uint8_t *payload, unsigned len)
{
    uint8_t *bank;

    if (len == 0 || (len & 3) || len > MMCS_GPS_PAYLOAD_MAX) {
        return -2;
    }
    if (s->reg[0x0c / 4] & STAT_RXV) {
        s->rx_dropped++;
        if (s->rx_dropped <= 8 || (s->rx_dropped & 0x3ff) == 0) {
            fprintf(stderr, "MMCS-GPS: RX bank busy -- block type=%u "
                    "len=%u dropped (%lu dropped so far)\n",
                    type, len, s->rx_dropped);
        }
        return -1;
    }
    bank = mmcs_gps_ram(s) + MMCS_GPS_BANK;
    stl_le_p(bank, type);
    bank[4] = 0;
    bank[5] = mmcs_gps_xor(payload, len);
    stw_le_p(bank + 6, len);
    memcpy(bank + MMCS_GPS_HDR, payload, len);
    s->reg[0x14 / 4] |= FLAG_LANDED | mmcs_gps_size_flag(len);
    s->reg[0x0c / 4] |= STAT_RXV;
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
                   "landed=%lu dropped=%lu)\n",
                   type, len, mmcs_gps_size_flag(len),
                   rc == 0 ? "landed" : rc == -1 ? "DROPPED (bank busy)" :
                   "REFUSED (length must be 4..0x3f8, a multiple of 4)",
                   (s->reg[0x0c / 4] & ~3u) | STAT_READY, s->reg[0x14 / 4],
                   s->level, s->injected, s->rx_landed, s->rx_dropped);
}
