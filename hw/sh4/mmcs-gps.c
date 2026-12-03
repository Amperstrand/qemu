/*
 * MMCS fork (GPS lane, 2026-12-03): the GPS receiver's SCIF channel at
 * 0xFFE4A000 (ledger S256) -- a lane-local, self-contained model.
 *
 * Why its own model and not hw/char/sh_serial.c: the stock SCIF never
 * sets SCFSR.DR on RX, never re-raises on an SCSCR write that enables
 * RIE with data already pending, has no SCEFR (+0x28) and answers an
 * 8-bit SCBRR read with an error. mmcs-input.c fixed the first two
 * live for SCIF1 (0xFFE41000); this file shares no code with either,
 * so the proven SCIF1 path stays byte-identical.
 *
 * Register map [I] -- the SH-4A SCIF layout; GPSLib.dll maps
 * 0xFFE4A000 (24 B) + 0xFFE4A020 (12 B) [V, S256]:
 *   +00 SCSMR  +04 SCBRR  +08 SCSCR  +0C SCFTDR  +10 SCFSR  +14 SCFRDR
 *   +18 SCFCR  +1C SCFDR  +20 SCSPTR +24 SCLSR  +28 SCEFR
 *
 * Interrupt [V] (nk.exe disasm; car-research lane report
 * 2026-12-03-gps-scif-model.md): the vendor kernel hooks this
 * channel's ISR (0x9080c21c) as HookInterrupt id 91 prio 5, i.e.
 * EVT 0x200 + 91*0x20 = 0xD60 (the S83 formula; dispatch slot 107 of
 * the table at 0x8867a000). The ISR returns the sysintr held in RAM
 * cell 0x88602b88, which the kernel init sets to 42 -- while GPSLib
 * defaults to SysIntr 29 (see the report's open items).
 *
 * Modelled: a 16-byte RX FIFO fed from a bounded host-side ring (the
 * 1 ms virtual pump waits while the FIFO is full or SCSCR.RE is
 * clear), live RDF/DR + SCFDR count, SCFCR.RTRG trigger and RFRST,
 * SCFCR.LOOP loopback, SCLSR.ORER on ring overflow, TX as a sink
 * (stderr, rate-limited). Not modelled: TXI/TEI/ERI, RX error flags,
 * SCEFR (reads 0). The RXI line level is RIE && DR (any pending
 * byte); the RTRG/timeout split of silicon is not reproduced.
 *
 * Env (default OFF -- the default boot never creates the device):
 *   MMCS_GPS=1          create the device
 *   MMCS_GPS_EVT=0xNNN  RXI stopgap: EVT injected on every RX IRQ edge
 *                       through the proven mmcs_inject_evt; default
 *                       0xd60, 0 = never inject
 *   MMCS_GPS_TRACE=1    log every MMIO access to stderr
 *
 * HMP: mmcs_gps_frame <hex-bytes>   queue RX bytes (the ux_drive seam)
 */

#include "qemu/osdep.h"
#include "hw/sh4/sh7777.h"
#include "qemu/timer.h"
#include "hw/irq.h"
#include "hw/sysbus.h"
#include "hw/qdev-core.h"
#include "qapi/error.h"
#include "qapi/qmp/qdict.h"
#include "qemu/cutils.h"
#include "monitor/hmp.h"
#include "monitor/monitor.h"

#define MMCS_GPS_BASE   0xFFE4A000
#define MMCS_GPS_WIN    0x30

#define MMCS_GPS_FIFO   16
#define MMCS_GPS_RING   4096

/* the L13-proven EVT injector, implemented in mmcs.c */
void mmcs_inject_evt(uint32_t evt);

#define TYPE_MMCS_GPS "mmcs-gps"
OBJECT_DECLARE_SIMPLE_TYPE(MmcsGpsState, MMCS_GPS)

/* SCSCR */
#define SCR_CKS     0x0003
#define SCR_RE      0x0010
#define SCR_TE      0x0020
#define SCR_RIE     0x0040
#define SCR_TIE     0x0080
/* SCFSR */
#define FSR_DR      0x0001
#define FSR_RDF     0x0002
#define FSR_PER     0x0004
#define FSR_FER     0x0008
#define FSR_BRK     0x0010
#define FSR_TDFE    0x0020
#define FSR_TEND    0x0040
#define FSR_ER      0x0080
#define FSR_W1C     (FSR_DR | FSR_RDF | FSR_PER | FSR_FER | FSR_BRK | \
                     FSR_TDFE | FSR_TEND | FSR_ER)
/* SCFCR */
#define FCR_LOOP    0x0001
#define FCR_RFRST   0x0002
#define FCR_TFRST   0x0004
#define FCR_RTRG    0x0180
/* SCLSR */
#define LSR_ORER    0x0001

struct MmcsGpsState {
    SysBusDevice parent_obj;
    MemoryRegion iomem;
    qemu_irq rxi;
    QEMUTimer *pump;

    uint16_t scsmr;
    uint8_t scbrr;
    uint16_t scscr;
    uint8_t scftdr;
    uint16_t scfsr;
    uint16_t scfcr;
    uint16_t scsptr;
    uint16_t sclsr;

    uint8_t fifo[MMCS_GPS_FIFO];
    unsigned fhead, fcnt;
    uint8_t ring[MMCS_GPS_RING];
    unsigned rhead, rtail, rcnt;

    uint32_t evt;
    bool trace;
    bool irq_level;

    unsigned long rx_queued, rx_dropped, rx_delivered;
    unsigned long tx_bytes;
};

static MmcsGpsState *mmcs_gps_dev;

static uint16_t mmcs_gps_fsr(MmcsGpsState *s);

static unsigned mmcs_gps_rtrg(MmcsGpsState *s)
{
    switch ((s->scfcr & FCR_RTRG) >> 7) {
    case 1:
        return 4;
    case 2:
        return 8;
    case 3:
        return 14;
    default:
        return 1;
    }
}

static void mmcs_gps_update_irq(MmcsGpsState *s);

static void mmcs_gps_pump(MmcsGpsState *s);

static void mmcs_gps_pump_cb(void *opaque)
{
    mmcs_gps_pump(opaque);
}

/* push host bytes into the pending ring; returns the accepted count */
static unsigned mmcs_gps_queue(MmcsGpsState *s, const uint8_t *buf, unsigned n)
{
    unsigned i, taken = 0;

    for (i = 0; i < n; i++) {
        if (s->rcnt >= MMCS_GPS_RING) {
            break;
        }
        s->ring[s->rhead] = buf[i];
        s->rhead = (s->rhead + 1) % MMCS_GPS_RING;
        s->rcnt++;
        taken++;
    }
    if (taken < n) {
        s->rx_dropped += n - taken;
        s->sclsr |= LSR_ORER;
        if (s->rx_dropped <= 8 || (s->rx_dropped & 0x3ff) == 0) {
            fprintf(stderr, "MMCS-GPS: RX ring full (%u B) -- %lu B dropped "
                    "so far (SCLSR.ORER set)\n", s->rcnt, s->rx_dropped);
        }
    }
    s->rx_queued += taken;
    mmcs_gps_pump(s);
    return taken;
}

/* ring -> FIFO while the receiver is enabled and the FIFO has room;
 * anything left waits for the 1 ms virtual pump */
static void mmcs_gps_pump(MmcsGpsState *s)
{
    unsigned before = s->fcnt;

    while (s->rcnt && s->fcnt < MMCS_GPS_FIFO && (s->scscr & SCR_RE)) {
        s->fifo[(s->fhead + s->fcnt) % MMCS_GPS_FIFO] = s->ring[s->rtail];
        s->rtail = (s->rtail + 1) % MMCS_GPS_RING;
        s->rcnt--;
        s->fcnt++;
        s->rx_delivered++;
    }
    if (s->rcnt && !timer_pending(s->pump)) {
        timer_mod(s->pump, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + SCALE_MS);
    }
    if (s->fcnt != before) {
        mmcs_gps_update_irq(s);
    }
}

/* RXI line = RIE && DR (any pending byte); one injected EVT per
 * assertion -- the line itself is the named "rxi" GPIO */
static void mmcs_gps_update_irq(MmcsGpsState *s)
{
    int level = (s->scscr & SCR_RIE) && s->fcnt != 0;

    if (level && !s->irq_level && s->evt) {
        mmcs_inject_evt(s->evt);
    }
    s->irq_level = level;
    qemu_set_irq(s->rxi, level);
}

static uint16_t mmcs_gps_fdr(MmcsGpsState *s)
{
    return s->fcnt & 0x1f;
}

static uint16_t mmcs_gps_fsr(MmcsGpsState *s)
{
    uint16_t r = s->scfsr & ~(FSR_DR | FSR_RDF);

    if (s->fcnt) {
        r |= FSR_DR;
    }
    if (s->fcnt >= mmcs_gps_rtrg(s)) {
        r |= FSR_RDF;
    }
    if (s->scscr & SCR_TE) {
        r |= FSR_TDFE | FSR_TEND;
    }
    return r;
}

static void mmcs_gps_scr_write(MmcsGpsState *s, uint16_t val)
{
    s->scscr = val;
    if (val & SCR_TE) {
        s->scfsr |= FSR_TDFE | FSR_TEND;
    } else {
        s->scfsr |= FSR_TEND;
    }
    mmcs_gps_pump(s);
    mmcs_gps_update_irq(s);
}

static void mmcs_gps_fsr_write(MmcsGpsState *s, uint16_t val)
{
    uint16_t clr = val & FSR_W1C;

    s->scfsr = mmcs_gps_fsr(s) & ~clr;
    if ((clr & (FSR_RDF | FSR_DR)) && s->irq_level) {
        /* the guest acked: RDF/DR re-assert live while data remains,
         * which on silicon is a fresh RXI assertion */
        s->irq_level = 0;
    }
    mmcs_gps_update_irq(s);
}

static void mmcs_gps_fcr_write(MmcsGpsState *s, uint16_t val)
{
    s->scfcr = val & ~(FCR_RFRST | FCR_TFRST);
    if (val & FCR_RFRST) {
        s->fhead = 0;
        s->fcnt = 0;
    }
    mmcs_gps_pump(s);
    mmcs_gps_update_irq(s);
}

static void mmcs_gps_tx(MmcsGpsState *s, uint8_t b)
{
    s->scftdr = b;
    s->tx_bytes++;
    if (s->tx_bytes <= 64) {
        fprintf(stderr, "MMCS-GPS: TX %02x\n", b);
        if (s->tx_bytes == 64) {
            fprintf(stderr, "MMCS-GPS: TX logging rate-limited from "
                    "here (1 line per 4096 B)\n");
        }
    } else if ((s->tx_bytes & 0xfff) == 0) {
        fprintf(stderr, "MMCS-GPS: TX rate-limited: %lu B so far (last "
                "%02x)\n", s->tx_bytes, b);
    }
    if (s->scfcr & FCR_LOOP) {
        mmcs_gps_queue(s, &b, 1);
    }
}

static uint64_t mmcs_gps_read(void *opaque, hwaddr offs, unsigned size)
{
    MmcsGpsState *s = opaque;
    uint16_t r = 0;

    switch (offs) {
    case 0x00:
        r = s->scsmr;
        break;
    case 0x04:
        r = s->scbrr;
        break;
    case 0x08:
        r = s->scscr;
        break;
    case 0x0c:                    /* SCFTDR: write-only */
        break;
    case 0x10:
        r = mmcs_gps_fsr(s);
        break;
    case 0x14:                    /* SCFRDR: pop */
        if (s->fcnt) {
            r = s->fifo[s->fhead];
            s->fhead = (s->fhead + 1) % MMCS_GPS_FIFO;
            s->fcnt--;
            mmcs_gps_pump(s);
            mmcs_gps_update_irq(s);
        }
        break;
    case 0x18:
        r = s->scfcr;
        break;
    case 0x1c:
        r = mmcs_gps_fdr(s);
        break;
    case 0x20:
        r = s->scsptr;
        break;
    case 0x24:
        r = s->sclsr;
        break;
    default:                      /* SCEFR + padding */
        break;
    }
    if (s->trace) {
        fprintf(stderr, "MMCS-GPS: read  %02x:%d -> %04x\n",
                (unsigned)offs, size, r);
    }
    return r;
}

static void mmcs_gps_write(void *opaque, hwaddr offs, uint64_t val,
                           unsigned size)
{
    MmcsGpsState *s = opaque;

    val &= 0xffff;
    if (s->trace) {
        fprintf(stderr, "MMCS-GPS: write %02x:%d <- %04x\n",
                (unsigned)offs, size, (unsigned)val);
    }
    switch (offs) {
    case 0x00:
        s->scsmr = val;
        break;
    case 0x04:
        s->scbrr = val & 0xff;
        break;
    case 0x08:
        mmcs_gps_scr_write(s, val);
        break;
    case 0x0c:
        mmcs_gps_tx(s, val & 0xff);
        break;
    case 0x10:
        mmcs_gps_fsr_write(s, val);
        break;
    case 0x18:
        mmcs_gps_fcr_write(s, val);
        break;
    case 0x20:
        s->scsptr = val;
        break;
    case 0x24:
        if (val & LSR_ORER) {
            s->sclsr &= ~LSR_ORER;
        }
        break;
    default:                      /* SCFRDR/SCEFDR/SCEFR + padding */
        break;
    }
}

static const MemoryRegionOps mmcs_gps_ops = {
    .read = mmcs_gps_read,
    .write = mmcs_gps_write,
    .endianness = DEVICE_NATIVE_ENDIAN,
    .impl = {
        .min_access_size = 1,
        .max_access_size = 2,
    },
};

static void mmcs_gps_reset(DeviceState *dev)
{
    MmcsGpsState *s = MMCS_GPS(dev);

    s->scsmr = 0;
    s->scbrr = 0xff;
    s->scscr = 0;
    s->scftdr = 0;
    s->scfsr = FSR_TDFE | FSR_TEND;
    s->scfcr = 0;
    s->scsptr = 0;
    s->sclsr = 0;
    s->fhead = 0;
    s->fcnt = 0;
    /* the host ring and the counters survive a reset */
    s->irq_level = 0;
    qemu_set_irq(s->rxi, 0);
}

static void mmcs_gps_instance_init(Object *obj)
{
    MmcsGpsState *s = MMCS_GPS(obj);

    qdev_init_gpio_out_named(DEVICE(s), &s->rxi, "rxi", 1);
}

static void mmcs_gps_realize(DeviceState *dev, Error **errp)
{
    MmcsGpsState *s = MMCS_GPS(dev);

    memory_region_init_io(&s->iomem, OBJECT(s), &mmcs_gps_ops, s,
                          TYPE_MMCS_GPS, MMCS_GPS_WIN);
    sysbus_init_mmio(SYS_BUS_DEVICE(s), &s->iomem);
    s->pump = timer_new_ms(QEMU_CLOCK_VIRTUAL, mmcs_gps_pump_cb, s);
}

static void mmcs_gps_class_init(ObjectClass *oc, void *data)
{
    DeviceClass *dc = DEVICE_CLASS(oc);

    dc->desc = "MMCS GPS receiver SCIF (0xFFE4A000)";
    dc->realize = mmcs_gps_realize;
    dc->reset = mmcs_gps_reset;
    /* created only by the MMCS machine's MMCS_GPS gate */
    dc->user_creatable = false;
}

static const TypeInfo mmcs_gps_info = {
    .name = TYPE_MMCS_GPS,
    .parent = TYPE_SYS_BUS_DEVICE,
    .instance_size = sizeof(MmcsGpsState),
    .instance_init = mmcs_gps_instance_init,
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

    dev = qdev_new(TYPE_MMCS_GPS);
    sysbus_realize_and_unref(SYS_BUS_DEVICE(dev), &error_fatal);
    sysbus_mmio_map(SYS_BUS_DEVICE(dev), 0, MMCS_GPS_BASE);
    s = MMCS_GPS(dev);
    mmcs_gps_dev = s;
    s->evt = mmcs_gps_evt_from_env();
    s->trace = getenv("MMCS_GPS_TRACE") != NULL;

    fprintf(stderr, "MMCS: GPS armed -- SCIF @0x%08x (16-B FIFO, %d-B RX "
            "ring), evt=%03x%s -- mmcs_gps_frame HMP verb live\n",
            MMCS_GPS_BASE, MMCS_GPS_RING, s->evt, s->trace ? " trace" : "");
}

/* the ux_drive.py seam: push raw GPS-receiver wire bytes into the RX
 * ring. One space-separated hex string per call (a whole NMEA sentence
 * or a binary reply). No validation: the guest's own parser is the
 * validator (the S160 law). Mirrors hmp_mmcs_frame on purpose -- the
 * parser is not factored out so this lane touches no shared code. */
void hmp_mmcs_gps_frame(Monitor *mon, const QDict *qdict)
{
    const char *hex = qdict_get_str(qdict, "hex");
    MmcsGpsState *s = mmcs_gps_dev;
    uint8_t f[512];
    unsigned n = 0, taken;

    if (!s) {
        monitor_printf(mon, "mmcs_gps_frame: GPS SCIF not armed "
                       "(boot with MMCS_GPS=1)\n");
        return;
    }
    while (*hex && n < sizeof(f)) {
        unsigned b;

        while (*hex == ' ') {
            hex++;
        }
        if (!*hex) {
            break;
        }
        if (sscanf(hex, "%2x", &b) != 1) {
            monitor_printf(mon, "mmcs_gps_frame: bad hex at '%s'\n", hex);
            return;
        }
        f[n++] = (uint8_t)b;
        hex += 2;
    }
    if (n == 0) {
        monitor_printf(mon, "mmcs_gps_frame: no bytes\n");
        return;
    }
    taken = mmcs_gps_queue(s, f, n);
    monitor_printf(mon, "mmcs_gps_frame: %u B queued, %u B dropped "
                   "(rcnt=%u fifo=%u fsr=%04x irq=%d)\n",
                   taken, n - taken, s->rcnt, s->fcnt, mmcs_gps_fsr(s),
                   s->irq_level);
}
