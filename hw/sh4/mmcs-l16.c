/*
 * MMCS fork (device split lane, 2026-11-30 — peer review M2c, split #9):
 * the L16/L18/L19 event-arming family — mmcs_l16_boot_parse (the
 * machine's daemon-arming hub: parses the boot list + arms every L16-
 * family knob), the HDEVT stub injection, the L16/L18 slot tables +
 * stubs, the L19 wake-cadence engine + movement signature — extracted
 * VERBATIM from hw/sh4/mmcs.c (pure code motion, zero behavior change;
 * validated by tests/qtest/mmcs-l7xev-test.c — its arming path runs
 * through mmcs_l16_boot_parse — and the byte-stability gates).
 * Decode history: S136-S160, the L-ladder's event spine.
 */
#include "qemu/osdep.h"
#include "hw/sh4/mmcs-l16.h"
#include "exec/cpu-common.h"
#include "qemu/timer.h"

/* HDEVT: the L15 free-running stub-injection experiment (env
 * MMCS_HDEVT; the pending counter is owned by mmcs.c — tick-serviced) */
extern int mmcs_hdevt_pending;

#define MMCS_L16_STUB_BASE 0xBF00E000
#define MMCS_L16_STUB_MARK 0xF0     /* marker cell at block+0xF0 */
const uint32_t mmcs_l16_evts[MMCS_L16_MAX] = {
    0x220, 0x260, 0x280, 0x2A0, 0x2C0, 0x2E0, 0x300, 0x320
};
const uint32_t mmcs_l16_slots[MMCS_L16_MAX] = {
    0x0867A044, 0x0867A04C, 0x0867A050, 0x0867A054,
    0x0867A058, 0x0867A05C, 0x0867A060, 0x0867A064
};

/* body = the L15 hdevt v2 stub verbatim (pool literals patched per
 * instance: .Le event VA + .Lm marker cell — located by VALUE search,
 * robust against layout drift) */
uint8_t mmcs_l16_stub[] = {
    0x22, 0x4f,                /* sts.l pr,@-r15 */
    0xe6, 0x2f,                /* mov.l r14,@-r15 */
    0x0f, 0xd4,                /* mov.l .Le,r4 */
    0x42, 0x50,                /* mov.l @(8,r4),r0 (proxy head) */
    0x08, 0x20,                /* tst r0,r0 */
    0x13, 0x89,                /* bt Lret (already delivered: no-op) */
    0x0a, 0xe1,                /* mov #10,r1 (marker: delivery entered) */
    0x0c, 0xd2,                /* mov.l .Lm,r2 */
    0x12, 0x22,                /* mov.l r1,@r2 */
    0x03, 0xe5,                /* mov #3,r5 (EVENT_SET) */
    0x0c, 0xd3,                /* mov.l .Lw,r3 */
    0x0b, 0x43,                /* jsr @r3 */
    0x09, 0x00,                /* nop */
    0x03, 0x6e,                /* mov r0,r14 (hWake = pTh) */
    0x0b, 0xe1,                /* mov #11,r1 (marker: walker returned) */
    0x08, 0xd2,                /* mov.l .Lm,r2 (reload: clobbered) */
    0x12, 0x22,                /* mov.l r1,@r2 */
    0xe8, 0x2e,                /* tst r14,r14 */
    0x06, 0x89,                /* bt Lret */
    0xe3, 0x64,                /* mov r14,r4 */
    0x08, 0xd3,                /* mov.l .Lmri,r3 */
    0x0b, 0x43,                /* jsr @r3 */
    0x09, 0x00,                /* nop */
    0x0d, 0xe1,                /* mov #13,r1 (marker: MRI done) */
    0x03, 0xd2,                /* mov.l .Lm,r2 */
    0x12, 0x22,                /* mov.l r1,@r2 */
    0xf6, 0x6e,                /* Lret: mov.l @r15+,r14 */
    0x26, 0x4f,                /* lds.l @r15+,pr */
    0x00, 0xe0,                /* mov #0,r0 (SYSINTR_NOP) */
    0x0b, 0x00,                /* rts */
    0x09, 0x00,                /* nop */
    0x09, 0x00,                /* nop (align pad) */
    0x00, 0xff, 0x00, 0xbf,    /* .Lm: marker cell */
    0x34, 0xc2, 0x6d, 0x90,    /* .Le: pEvent (patched) */
    0x68, 0x7f, 0x82, 0x90,    /* .Lw: 0x90827f68 walker */
    0xe8, 0x78, 0x82, 0x90,    /* .Lmri: 0x908278e8 MRI */
};


/* MMCS fork (L18): the v3 wake-completion stub (MMCS_L18EV). DECODE
 * (L18: SCHEDTRACE cell tracer + gdb bps at the switcher 0x90822b68 /
 * MRI 0x908278e8 / MakeRun 0x90825ee4 + Z2 pick-watchpoints): the
 * system has run WITHOUT its scheduler since t~3s — the servant death
 * while current froze pick (0x8867efa4) and pCurTh (KData+0x94) on the
 * corpse, and the CPU fell into the pc=0 kill-stack loop; every wake
 * since executes through the tick-interrupt context (the trampoline's
 * ctx load) WITHOUT the scheduler bookkeeping: the vendor walker
 * (0x90827f68) unlinks the waitblock and leaves the waiter
 * RUNNABLE(1)-not-queued, and the stub's MRI (0x908278e8) SKIPS it
 * (MRI MakeRuns only NEEDSRUN(3) — stock mirror schedule.c:967).
 * Z2 GROUND TRUTH on the pick cell 0x8867efa4: its writers = the
 * MakeRun-family enqueue (0x9082601c-class) and 0x90827452 — the
 * next-thread RECOMPUTE, called from drain2 (0x90827148), called from
 * the switcher entry (0x90822ba0) ONLY when word 0x88679888 == 1; the
 * switcher itself is only entered from a KCall-exit when BYTE
 * 0x88679884 == 1 (the KCall-thunk tail check: mov.b @r1; cmp/eq #1 ->
 * save-ctx -> bra 0x90822b68). The recompute walks the run-queue bands
 * from band 0, so it naturally replaces the stale corpse pick with the
 * highest live queued thread. v3 = v1 (walker + MRI) + MakeRun(hWake)
 * (the enqueue half MRI would have done for a NEEDSRUN waiter) + the
 * vendor's paired resched protocol: BYTE 0x88679884=1 (switcher entry)
 * and WORD 0x88679888=1 (drain2 pick recompute). Markers: 10 delivery,
 * 11 walker returned, 13 MRI done, 14 MakeRun done, 15 flag byte set,
 * 16 drain word set (cell at block+0xF0, same as v1/v2). */
uint8_t mmcs_l18_stub[] = {
    0x22, 0x4f,                /* sts.l pr,@-r15 */
    0xe6, 0x2f,                /* mov.l r14,@-r15 */
    0x21, 0xd4,                /* mov.l .Le,r4        (@+140) */
    0x42, 0x50,                /* mov.l @(8,r4),r0 (proxy head) */
    0x08, 0x20,                /* tst r0,r0 */
    0x37, 0x89,                /* bt Lret124 (already delivered) */
    0x0a, 0xe1,                /* mov #10,r1 */
    0x1e, 0xd2,                /* mov.l .Lm,r2        (@+136) */
    0x12, 0x22,                /* mov.l r1,@r2 */
    0x03, 0xe5,                /* mov #3,r5 (EVENT_SET) */
    0x1e, 0xd3,                /* mov.l .Lw,r3        (@+144) */
    0x0b, 0x43,                /* jsr @r3 */
    0x09, 0x00,                /* nop */
    0x03, 0x6e,                /* mov r0,r14 (hWake = pTh) */
    0x0b, 0xe1,                /* mov #11,r1 */
    0x1a, 0xd2,                /* mov.l .Lm,r2        (@+136) */
    0x12, 0x22,                /* mov.l r1,@r2 */
    0xe8, 0x2e,                /* tst r14,r14 */
    0x2a, 0x89,                /* bt Lret124 */
    0xe3, 0x64,                /* mov r14,r4 */
    0x1a, 0xd3,                /* mov.l .Lmri,r3      (@+148) */
    0x0b, 0x43,                /* jsr @r3 */
    0x09, 0x00,                /* nop */
    0x0d, 0xe1,                /* mov #13,r1 (MRI done) */
    0x15, 0xd2,                /* mov.l .Lm,r2        (@+136) */
    0x12, 0x22,                /* mov.l r1,@r2 */
    0xe3, 0x64,                /* mov r14,r4 */
    0x18, 0xd3,                /* mov.l .Lmk,r3       (@+152) */
    0x0b, 0x43,                /* jsr @r3 (MakeRun) */
    0x09, 0x00,                /* nop */
    0x0e, 0xe1,                /* mov #14,r1 (MakeRun done) */
    0x12, 0xd2,                /* mov.l .Lm,r2        (@+136) */
    0x12, 0x22,                /* mov.l r1,@r2 */
    0x01, 0xe1,                /* mov #1,r1 */
    0x15, 0xd2,                /* mov.l .Lf,r2        (@+156) */
    0x10, 0x22,                /* mov.b r1,@r2 (switcher-entry flag) */
    0x0f, 0xe1,                /* mov #15,r1 (flag byte set) */
    0x0f, 0xd2,                /* mov.l .Lm,r2        (@+136) */
    0x12, 0x22,                /* mov.l r1,@r2 */
    0x01, 0xe1,                /* mov #1,r1 */
    0x13, 0xd2,                /* mov.l .Lf2,r2       (@+160) */
    0x12, 0x22,                /* mov.l r1,@r2 (drain2 pick-recompute) */
    0x10, 0xe1,                /* mov #16,r1 (drain word set) */
    0x0c, 0xd2,                /* mov.l .Lm,r2        (@+136) */
    0x12, 0x22,                /* mov.l r1,@r2 */
    0xe3, 0x64,                /* mov r14,r4 (hWake) */
    0x11, 0xd2,                /* mov.l .Lpick,r2     (@+164) */
    0x42, 0x22,                /* mov.l r4,@r2 (pick = hWake — the
                                 * vendor pick-set write class; the
                                 * switcher's drain2 recompute may
                                 * override it with the band walk) */
    0x11, 0xe1,                /* mov #17,r1 (pick set) */
    0x09, 0xd2,                /* mov.l .Lm,r2        (@+136) */
    0x12, 0x22,                /* mov.l r1,@r2 */
    0x10, 0xd2,                /* mov.l .Lpcur,r2     (@+168) */
    0x20, 0x5e,                /* mov.l @r2,r14 (r14 = pCurTh — the
                                 * switcher's "current" it saves) */
    0x12, 0xe1,                /* mov #18,r1 (r14 set) */
    0x06, 0xd2,                /* mov.l .Lm,r2        (@+136) */
    0x12, 0x22,                /* mov.l r1,@r2 */
    0x0e, 0xd3,                /* mov.l .Lsw,r3       (@+172) */
    0x0b, 0x43,                /* jsr @r3 (the vendor switcher
                                 * 0x90822b68: saves r14's ctx, drains
                                 * (drain2 = the pick recompute), loads
                                 * the pick's ctx — execution continues
                                 * THERE; the marker 19 below only runs
                                 * if no switch happened) */
    0x09, 0x00,                /* nop */
    0x13, 0xe1,                /* mov #19,r1 (switcher returned = no
                                 * switch — the pick equaled current) */
    0x03, 0xd2,                /* mov.l .Lm,r2        (@+136) */
    0x12, 0x22,                /* mov.l r1,@r2 */
    0xf6, 0x6f,                /* Lret124: mov.l @r15+,r14 */
    0x26, 0x4f,                /* lds.l @r15+,pr */
    0x00, 0xe0,                /* mov #0,r0 (SYSINTR_NOP) */
    0x0b, 0x00,                /* rts */
    0x09, 0x00,                /* nop */
    0x09, 0x00,                /* nop (pad) */
    0x00, 0xff, 0x00, 0xbf,    /* +136 .Lm: marker cell */
    0x34, 0xc2, 0x6d, 0x90,    /* +140 .Le: pEvent (patched) */
    0x68, 0x7f, 0x82, 0x90,    /* +144 .Lw: 0x90827f68 walker */
    0xe8, 0x78, 0x82, 0x90,    /* +148 .Lmri: 0x908278e8 MRI */
    0xe4, 0x5e, 0x82, 0x90,    /* +152 .Lmk: 0x90825ee4 MakeRun */
    0x84, 0x98, 0x67, 0x88,    /* +156 .Lf: 0x88679884 resched BYTE */
    0x88, 0x98, 0x67, 0x88,    /* +160 .Lf2: 0x88679888 drain2 WORD */
    0xa4, 0xef, 0x67, 0x88,    /* +164 .Lpick: 0x8867efa4 pick cell */
    0x94, 0x98, 0x67, 0x88,    /* +168 .Lpcur: 0x88679894 pCurTh */
    0x68, 0x2b, 0x82, 0x90,    /* +172 .Lsw: 0x90822b68 switcher */
};

const struct mmcs_l19_sig_cell mmcs_l19_sig_cells[] = {
    { 0x1069C6B4 }, { 0x1069C738 },   /* 9069c6ac +0x8/+0x8c */
    { 0x106A35A0 }, { 0x106A3624 },   /* 906a3598 +0x8/+0x8c */
    { 0x106A363C }, { 0x106A36C0 },   /* 906a3634 +0x8/+0x8c */
    { 0x0867AB14 }, { 0x0867AB34 },   /* the PNP queue struct (0x20) */
    { 0x0867EFA4 }, { 0x0867EFA0 },   /* pick / pRunnable */
    { 0x08679894 },                   /* pCurTh */
    { 0x106A3700 }, { 0x106A37A8 },   /* PNPThread state16/ctx pc */
    { 0x106DCAD8 },                   /* waiter C state16 */
    { 0x106FF030 },                   /* MAIN thread state16 */
    { 0x106CA24C },                   /* LaunchXX walker state16 */
};
/* MMCS_L19_NSIG: in the header */

/* savestate lane: per-daemon movement-signature state, hoisted from
 * the scan functions' function-local statics so the snapshot can
 * stream them (a restored daemon that re-arms from have_prev=0 can
 * deliver a wake the no-snapshot run would not — the quiet-park
 * discipline must survive the snapshot). */
uint8_t mmcs_l19_sig[MMCS_L19_NSIG];


void mmcs_l16_slot_restore(void *opaque)
{
    struct mmcs_l16_ent *e = opaque;
    static const uint32_t dflt = 0x90822e40;
    cpu_physical_memory_write(e->slot_pa, &dflt, 4);
    fprintf(stderr, "MMCS-L16: dispatch slot evt %03x restored\n",
            e->evt_code);
}


void mmcs_l18ev_fire(void *opaque)
{
    struct mmcs_l16_ent *e = opaque;
    uint32_t slot_cur = 0;
    cpu_physical_memory_read(e->slot_pa, &slot_cur, 4);
    if (slot_cur != 0x90822e40) {
        fprintf(stderr, "MMCS-L18: evt %03x slot busy (%08x) - SKIPPED\n",
                e->evt_code, slot_cur);
        return;
    }
    uint8_t stub[sizeof mmcs_l18_stub];
    memcpy(stub, mmcs_l18_stub, sizeof stub);
    uint8_t *le = (uint8_t *)memmem(stub, sizeof stub, "\x34\xc2\x6d\x90", 4);
    uint8_t *lm = (uint8_t *)memmem(stub, sizeof stub, "\x00\xff\x00\xbf", 4);
    if (!le || !lm) {
        fprintf(stderr, "MMCS-L18: stub literal locate FAILED\n");
        return;
    }
    stl_le_p(le, e->evt_va);
    stl_le_p(lm, e->stub_va + MMCS_L16_STUB_MARK);
    cpu_physical_memory_write(e->stub_va - 0xA0000000, stub,
                              sizeof stub);
    cpu_physical_memory_write(e->slot_pa, &e->stub_va, 4);
    e->pending = 8;    /* chain the next ticks (guard = no-op re-fires) */
    fprintf(stderr, "MMCS-L18: v2 stub @%08x for event %08x, slot evt %03x "
            "wired (walker+MRI+MakeRun+resched), chained to next ticks\n",
            e->stub_va, e->evt_va, e->evt_code);
    QEMUTimer *t = timer_new_ms(QEMU_CLOCK_VIRTUAL, mmcs_l16_slot_restore,
                                e);
    timer_mod(t, qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL) + 100);
}

void mmcs_l19_signature(uint8_t *out)
{
    unsigned o = 0;
    for (unsigned i = 0; i < ARRAY_SIZE(mmcs_l19_sig_cells); i++) {
        cpu_physical_memory_read(mmcs_l19_sig_cells[i].pa, out + o, 4);
        o += 4;
    }
}

/* MMCS fork (L19): MMCS_L19TH=threadVA@ms[,threadVA@ms] — the THREAD-
 * level enqueue completion (v5 stub; the original decode comment was
 * truncated by the L32 block insertion — see git history for the full
 * text; mechanism summary: MakeRun(pThread) + the resched protocol
 * stores + pick=pThread + r14=pCurTh + jsr the vendor switcher). */
static uint8_t mmcs_l19th_stub[] = {
    0x22, 0x4f, 0xe6, 0x2f,        /* sts.l pr,@-r15; mov.l r14,@-r15 */
    0x10, 0xd4, 0x43, 0x50,        /* mov.l .Lt,r4; mov.l @(12,r4),r0 */
    0x03, 0xc9, 0x01, 0x88,        /* and #3,r0; cmp/eq #1,r0 */
    0x03, 0x89, 0x03, 0x88,        /* bt mk; cmp/eq #3,r0 */
    0x01, 0x89, 0x14, 0xa0,        /* bt mk; bra Lret */
    0x09, 0x00, 0x09, 0x00,        /* nop; nop (mk: + align pad) */
    0x0c, 0xd3, 0x0b, 0x43,        /* mk: mov.l .Lmk,r3; jsr @r3 */
    0x09, 0x00, 0x01, 0xe1,        /* nop; mov #1,r1 */
    0x0b, 0xd2, 0x12, 0x22,        /* mov.l .Lf,r2; mov.l r1,@r2 */
    0x01, 0xe1, 0x09, 0x00,        /* mov #1,r1; nop (align) */
    0x0a, 0xd2, 0x12, 0x22,        /* mov.l .Lf2,r2; mov.l r1,@r2 */
    0x06, 0xd4, 0x09, 0x00,        /* mov.l .Lt,r4; nop (align) */
    0x09, 0xd2, 0x42, 0x22,        /* mov.l .Lpick,r2; mov.l r4,@r2 */
    0x09, 0xd2, 0x20, 0x5e,        /* mov.l .Lpcur,r2; mov.l @r2,r14 */
    0x09, 0xd3, 0x0b, 0x43,        /* mov.l .Lsw,r3; jsr @r3 */
    0x09, 0x00, 0xf6, 0x6e,        /* nop; Lret: mov.l @r15+,r14 */
    0x26, 0x4f, 0x00, 0xe0,        /* lds.l @r15+,pr; mov #0,r0 */
    0x0b, 0x00, 0x09, 0x00,        /* rts; nop */
    0x34, 0xc2, 0x6d, 0x90,        /* +0x48 .Lt: thread VA (patched) */
    0xe4, 0x5e, 0x82, 0x90,        /* .Lmk: 0x90825ee4 MakeRun */
    0x84, 0x98, 0x67, 0x88,        /* .Lf: 0x88679884 resched byte */
    0x88, 0x98, 0x67, 0x88,        /* .Lf2: 0x88679888 drain2 word */
    0xa4, 0xef, 0x67, 0x88,        /* .Lpick: 0x8867efa4 */
    0x94, 0x98, 0x67, 0x88,        /* .Lpcur: 0x88679894 */
    0x68, 0x2b, 0x82, 0x90,        /* .Lsw: 0x90822b68 switcher */
};

void mmcs_l19th_fire(void *opaque)
{
    struct mmcs_l16_ent *e = opaque;
    uint32_t slot_cur = 0;
    cpu_physical_memory_read(e->slot_pa, &slot_cur, 4);
    if (slot_cur != 0x90822e40) {
        fprintf(stderr, "MMCS-L19TH: evt %03x slot busy (%08x) - SKIPPED\n",
                e->evt_code, slot_cur);
        return;
    }
    uint8_t stub[sizeof mmcs_l19th_stub];
    memcpy(stub, mmcs_l19th_stub, sizeof stub);
    uint8_t *lt = (uint8_t *)memmem(stub, sizeof stub, "\x34\xc2\x6d\x90", 4);
    if (!lt) {
        fprintf(stderr, "MMCS-L19TH: stub literal locate FAILED\n");
        return;
    }
    stl_le_p(lt, e->evt_va);
    cpu_physical_memory_write(e->stub_va - 0xA0000000, stub,
                              sizeof stub);
    cpu_physical_memory_write(e->slot_pa, &e->stub_va, 4);
    e->pending = 8;    /* chain the next ticks (guard = no-op re-fires) */
    fprintf(stderr, "MMCS-L19TH: thread-completion stub @%08x for thread "
            "%08x, slot evt %03x wired (MakeRun+resched+switcher), "
            "chained\n", e->stub_va, e->evt_va, e->evt_code);
    QEMUTimer *t = timer_new_ms(QEMU_CLOCK_VIRTUAL, mmcs_l16_slot_restore,
                                e);
    timer_mod(t, qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL) + 100);
}

void mmcs_l19ev_fire(void *opaque)
{
    struct mmcs_l16_ent *e = opaque;
    uint32_t slot_cur = 0;
    cpu_physical_memory_read(e->slot_pa, &slot_cur, 4);
    if (slot_cur != 0x90822e40) {
        fprintf(stderr, "MMCS-L19: evt %03x slot busy (%08x) - SKIPPED\n",
                e->evt_code, slot_cur);
        return;
    }
    uint8_t stub[sizeof mmcs_l18_stub];
    memcpy(stub, mmcs_l18_stub, sizeof stub);
    uint8_t *le = (uint8_t *)memmem(stub, sizeof stub, "\x34\xc2\x6d\x90", 4);
    uint8_t *lm = (uint8_t *)memmem(stub, sizeof stub, "\x00\xff\x00\xbf", 4);
    if (!le || !lm) {
        fprintf(stderr, "MMCS-L19: stub literal locate FAILED\n");
        return;
    }
    stl_le_p(le, e->evt_va);
    stl_le_p(lm, e->stub_va + MMCS_L16_STUB_MARK);
    cpu_physical_memory_write(e->stub_va - 0xA0000000, stub,
                              sizeof stub);
    cpu_physical_memory_write(e->slot_pa, &e->stub_va, 4);
    /* no 100ms slot restore: the daemon keeps its slot wired for the
     * session — the in-stub guard (event+0x8 proxy head) makes idle
     * dispatches no-ops, and a vendor ISR claiming the slot simply
     * takes the evt over (the L18 self-registered ISR took 0x300,
     * which is why L19 skips that index) */
    e->daemon = 1;
    e->pending = 0;
    mmcs_l19_armed = 1;
    fprintf(stderr, "MMCS-L19: daemon stub @%08x for event %08x, slot evt "
            "%03x wired (walker+MRI+MakeRun+resched), cadence %ums\n",
            e->stub_va, e->evt_va, e->evt_code, mmcs_l19_cadence_ms);
}

/* one scan per cadence period, from the tick chain. r1/r2 lessons:
 * BOTH list cells matter — the +0x8 cell (the stub's guard list)
 * produced r1's real queue-event wake (marker 0x12, full switch) while
 * the +0x88 cell tracks the waitblock the walker unlinks; r2's
 * +0x88-only gate starved those lanes. Gate = EITHER cell non-zero;
 * the in-stub guard + the walker's own list check no-op a stale fire
 * (r1 marker 0x0b = harmless). Bound: the movement signature is
 * sampled EVERY scan (armed or parked) — 60 consecutive quiet scans
 * park the daemon, ANY movement re-arms it (r1 showed 176s dead zones
 * followed by late scheduler blips; the pump's own dry-well case-1
 * iterations reset nothing). */
#define MMCS_L19_QUIET_PARK 60
void mmcs_l19_scan(void)
{
    uint8_t sig[MMCS_L19_NSIG];
    if (mmcs_l19_total >= mmcs_l19_max_deliv) {
        if (mmcs_l19_armed) {
            fprintf(stderr, "MMCS-L19: hard cap %u deliveries reached - "
                    "daemon parked\n", mmcs_l19_total);
            mmcs_l19_armed = 0;
        }
        return;
    }
    mmcs_l19_signature(sig);
    bool moved = mmcs_l19_sig_have
                 && memcmp(sig, mmcs_l19_sig, MMCS_L19_NSIG) != 0;
    memcpy(mmcs_l19_sig, sig, MMCS_L19_NSIG);
    mmcs_l19_sig_have = 1;
    if (moved) {
        mmcs_l19_quiet = 0;
        if (!mmcs_l19_armed) {
            mmcs_l19_armed = 1;
            fprintf(stderr, "MMCS-L19: t=%" PRId64 "ms movement while "
                    "parked - re-armed (%u deliveries used)\n",
                    qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL), mmcs_l19_total);
        }
    } else if (mmcs_l19_armed && ++mmcs_l19_quiet >= MMCS_L19_QUIET_PARK) {
        fprintf(stderr, "MMCS-L19: t=%" PRId64 "ms %u quiet scans - "
                "daemon parked at %u deliveries\n",
                qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL), mmcs_l19_quiet,
                mmcs_l19_total);
        mmcs_l19_armed = 0;
        mmcs_l19_quiet = 0;
    }
    if (!mmcs_l19_armed) {
        return;
    }
    /* the arena scan: the static L16-era event addresses go STALE the
     * moment the pump resumes (r4: its init re-created the msgqueue/
     * events, freeing the old slots — the daemon then fired 60x on
     * recycled junk). The faithful generalization: scan the kernel
     * object arena (P1 0x90680000-0x90700000, bulk-read) for ANY
     * EVNT-class object (event+0x94 -> HDATA, HDATA+0xc == the EVNT
     * CINFO 0x90822040) that sits SIGNALED (+0x8d == 1) with a linked
     * kstack waitblock (+0x8 / +0x88 in 0xd0000000-0xd1000000) = a
     * pending lost wake, wherever the arena put it. The delivery stub
     * (entry 0, evt 0x2C0) gets its .Le pool patched to the found
     * object per delivery. */
    static uint8_t arena[0x80000];
    static uint32_t pick_obj, pick_w8, pick_w88;
    cpu_physical_memory_read(0x10680000, arena, sizeof arena);
    pick_obj = 0;
    for (uint32_t o = 0; o + 0x98 <= sizeof arena; o += 4) {
        uint32_t w8, w88, w8c, hdata;
        memcpy(&w8, arena + o + 0x8, 4);
        memcpy(&w88, arena + o + 0x88, 4);
        if (((w8 | w88) & 0xff000000) != 0xd0000000) {
            continue;
        }
        memcpy(&w8c, arena + o + 0x8c, 4);
        if (((w8c >> 8) & 0xff) != 1) {
            continue;                   /* not signaled */
        }
        memcpy(&hdata, arena + o + 0x94, 4);
        if (hdata < 0x90680000 || hdata >= 0x90700000) {
            continue;
        }
        uint32_t pci;
        uint32_t po = hdata - 0x90680000;
        if (po + 0x10 > sizeof arena) {
            continue;
        }
        memcpy(&pci, arena + po + 0xc, 4);
        if (pci != 0x90822040) {
            continue;                   /* not EVNT */
        }
        pick_obj = 0x90680000 + o;
        pick_w8 = w8;
        pick_w88 = w88;
        break;                          /* first hit: one per cycle */
    }
    if (!pick_obj) {
        /* census: bounded no-pick sample so a silent pump lane is
         * diagnosable from the log alone */
        if (++mmcs_l19_nopick % 60 == 1) {
            fprintf(stderr, "MMCS-L19: t=%" PRId64 "ms no lost wake in "
                    "the arena (scan %u)\n",
                    qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL), mmcs_l19_nopick);
        }
        return;               /* nothing wake-pending: stay silent */
    }
    mmcs_l19_nopick = 0;
    /* patch the generic delivery stub's event literal (.Le at +140)
     * and arm the delivery */
    for (int i = 0; i < MMCS_L16_MAX; i++) {
        struct mmcs_l16_ent *e = &mmcs_l16_ents[i];
        if (!e->daemon || e->pending) {
            continue;
        }
        uint32_t le = e->stub_va - 0xA0000000 + 140;
        cpu_physical_memory_write(le, &pick_obj, 4);
        e->pending = 1;
        e->ndeliv++;
        mmcs_l19_total++;
        fprintf(stderr, "MMCS-L19: t=%" PRId64 "ms deliver evt %03x "
                "ARENA event %08x (+0x8=%08x +0x88=%08x, delivery "
                "%u/%u)\n",
                qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL), e->evt_code,
                pick_obj, pick_w8, pick_w88, mmcs_l19_total,
                mmcs_l19_max_deliv);
        break;
    }
}

void mmcs_l16ev_fire(void *opaque)
{
    struct mmcs_l16_ent *e = opaque;
    uint32_t slot_cur = 0;
    cpu_physical_memory_read(e->slot_pa, &slot_cur, 4);
    if (slot_cur != 0x90822e40) {
        fprintf(stderr, "MMCS-L16: evt %03x slot busy (%08x) - SKIPPED\n",
                e->evt_code, slot_cur);
        return;
    }
    /* patch the two pool literals into a scratch copy (the pristine
     * template must never be mutated — later fires search it again) */
    uint8_t stub[sizeof mmcs_l16_stub];
    memcpy(stub, mmcs_l16_stub, sizeof stub);
    uint8_t *le = (uint8_t *)memmem(stub, sizeof stub, "\x34\xc2\x6d\x90", 4);
    uint8_t *lm = (uint8_t *)memmem(stub, sizeof stub, "\x00\xff\x00\xbf", 4);
    if (!le || !lm) {
        fprintf(stderr, "MMCS-L16: stub literal locate FAILED\n");
        return;
    }
    stl_le_p(le, e->evt_va);
    stl_le_p(lm, e->stub_va + MMCS_L16_STUB_MARK);
    /* P2 alias -> phys: subtract the P2 base 0xA0000000 (0xBF00Exxx ->
     * 0x1F00Exxx; the L15 hdevt stub at 0xBF00F000 uses the same
     * arithmetic — a -0x8000000/P1-style subtraction writes nowhere) */
    cpu_physical_memory_write(e->stub_va - 0xA0000000, stub,
                              sizeof stub);
    cpu_physical_memory_write(e->slot_pa, &e->stub_va, 4);
    e->pending = 8;    /* chain the next ticks (guard = no-op re-fires) */
    fprintf(stderr, "MMCS-L16: stub @%08x for event %08x, slot evt %03x "
            "wired, chained to next ticks\n",
            e->stub_va, e->evt_va, e->evt_code);
    QEMUTimer *t = timer_new_ms(QEMU_CLOCK_VIRTUAL, mmcs_l16_slot_restore,
                                e);
    timer_mod(t, qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL) + 100);
}

void mmcs_l16_boot_parse(void)
{
    /* L18: MMCS_L18EV parses identically but arms the v2 completion
     * stubs on the FREE dispatch slots (indices 4..7: evt
     * 0x2C0/0x2E0/0x300/0x320 — the L16 census verified only the
     * default handler there) at 0xBF00E800+n*0x100 (clear of the L16
     * stubs below and the L14 hdevt stub at 0xF000).
     * L19: MMCS_L19EV shares the L18 slots/stubs but arms the
     * wake-cadence daemon (mmcs_l19ev_fire + the tick-chain scan);
     * indices {4,5,7} — index 6 (evt 0x300) stays FREE because the
     * real vendor ISR 0x9080cf0c self-registers there by t=210s.
     * L19TH: the thread-level enqueue completion (mmcs_l19th_fire)
     * on the L16-era slots 0-1 (evt 0x220/0x260), stubs at
     * 0xBF00EC00+n*0x100 (max 2 — 0xEF00 collides with hdevt). */
    const struct { const char *env; int first, base; int v2; } lists[] = {
        { "MMCS_L16EV", 0, MMCS_L16_STUB_BASE, 0 },
        { "MMCS_L18EV", 4, 0xBF00E800, 1 },
        { "MMCS_L19EV", 4, 0xBF00E800, 2 },
        { "MMCS_L19TH", 0, 0xBF00EC00, 3 },
    };
    if (getenv("MMCS_L18EV") && getenv("MMCS_L19EV")) {
        fprintf(stderr, "MMCS-L19: supersedes MMCS_L18EV — drop L18EV "
                "from the combo; not arming L19\n");
        return;
    }
    if (getenv("MMCS_L16EV") && getenv("MMCS_L19TH")) {
        fprintf(stderr, "MMCS-L19TH: shares slots 0-1 with MMCS_L16EV — "
                "drop L16EV; not arming L19TH\n");
        return;
    }
    /* L26: the DoWait-orphan wake daemon — slot idx 2 (evt 0x280)
     * would collide with MMCS_L16EV list entries >= 2 */
    if (getenv("MMCS_L32EV")) {
        if (getenv("MMCS_L19TH")) {
            fprintf(stderr, "MMCS-L32: shares slot idx 0 (evt 0x220) "
                    "with MMCS_L19TH — drop L19TH; not arming L32\n");
        } else {
            mmcs_l32_cadence_ms =
                atoi(getenv("MMCS_L32EV_MS") ? : "2000");
            if (!mmcs_l32_cadence_ms) {
                mmcs_l32_cadence_ms = 2000;
            }
            mmcs_l32_max_deliv = atoi(getenv("MMCS_L32EV_MAX") ? : "64");
            if (!mmcs_l32_max_deliv) {
                mmcs_l32_max_deliv = 64;
            }
            mmcs_l32_armed = 1;
            fprintf(stderr, "MMCS-L32: create-completion event daemon "
                    "armed (cadence %ums, cap %u; stub %08x slot evt "
                    "0x220 wired on first delivery)\n",
                    mmcs_l32_cadence_ms, mmcs_l32_max_deliv,
                    MMCS_L32_STUB_VA);
        }
    }
    /* L46: the create-interlock SPLIT repair (one-shot; shares the
     * L32 slot machinery, pending/slot-guarded — see mmcs_l46_scan) */
    if (getenv("MMCS_L46FIX")) {
        if (getenv("MMCS_L19TH")) {
            fprintf(stderr, "MMCS-L46: shares slot idx 0 (evt 0x220) "
                    "with MMCS_L19TH — drop L19TH; not arming L46\n");
        } else {
            mmcs_l46_cadence_ms =
                atoi(getenv("MMCS_L46FIX_MS") ? : "2000");
            if (!mmcs_l46_cadence_ms) {
                mmcs_l46_cadence_ms = 2000;
            }
            mmcs_l46_armed = 1;
            fprintf(stderr, "MMCS-L46: create-interlock SPLIT repair "
                    "armed (one-shot, cadence %ums; stock completion "
                    "SET + v7 wake on the walker's own waited "
                    "object)\n", mmcs_l46_cadence_ms);
        }
    }
    /* L47: the true-base wake-eval ctx repair (repeating, capped;
     * shares the L32 slot machinery, pending/slot-guarded — see
     * mmcs_l47_scan) */
    if (getenv("MMCS_L47FIX")) {
        if (getenv("MMCS_L19TH")) {
            fprintf(stderr, "MMCS-L47: shares slot idx 0 (evt 0x220) "
                    "with MMCS_L19TH — drop L19TH; not arming L47\n");
        } else {
            mmcs_l47_cadence_ms =
                atoi(getenv("MMCS_L47FIX_MS") ? : "2000");
            if (!mmcs_l47_cadence_ms) {
                mmcs_l47_cadence_ms = 2000;
            }
            mmcs_l47_max_deliv =
                atoi(getenv("MMCS_L47FIX_MAX") ? : "8");
            if (!mmcs_l47_max_deliv) {
                mmcs_l47_max_deliv = 8;
            }
            mmcs_l47_armed = 1;
            fprintf(stderr, "MMCS-L47: true-base wake-eval ctx repair "
                    "armed (repeating, cadence %ums, cap %u; entry base "
                    "wobj+8 + type byte 4 + result cell 0 + stock SET + "
                    "v7 wake)\n", mmcs_l47_cadence_ms, mmcs_l47_max_deliv);
        }
    }
    /* L50: the create-retry exit tape (READ-ONLY diagnostic — no
     * guest writes; safe to combine with everything) */
    if (getenv("MMCS_L50DBG")) {
        mmcs_l50_cadence_ms =
            atoi(getenv("MMCS_L50DBG_MS") ? : "250");
        if (!mmcs_l50_cadence_ms) {
            mmcs_l50_cadence_ms = 250;
        }
        mmcs_l50_max_lines =
            atoi(getenv("MMCS_L50DBG_MAX") ? : "600");
        if (!mmcs_l50_max_lines) {
            mmcs_l50_max_lines = 600;
        }
        mmcs_l50_armed = 1;
        fprintf(stderr, "MMCS-L50: create-retry exit tape armed "
                "(read-only, cadence %ums, max %u lines)\n",
                mmcs_l50_cadence_ms, mmcs_l50_max_lines);
        if (getenv("MMCS_L55DBG")) {
            mmcs_l55dbg_armed = 1;
            fprintf(stderr, "MMCS-L55: psi-array resolve diagnostic "
                    "armed (read-only, rides the L50 lines)\n");
        }
    }
    /* L36: the post-exit requeue daemon — slot idx 3 (evt 0x2A0)
     * would collide with MMCS_L16EV list entries >= 3 */
    if (getenv("MMCS_L36EV")) {
        if (getenv("MMCS_L16EV")) {
            fprintf(stderr, "MMCS-L36: shares slot idx 3 (evt 0x2a0) "
                    "with MMCS_L16EV — drop L16EV; not arming L36\n");
        } else {
            mmcs_l36_cadence_ms =
                atoi(getenv("MMCS_L36EV_MS") ? : "2000");
            if (!mmcs_l36_cadence_ms) {
                mmcs_l36_cadence_ms = 2000;
            }
            mmcs_l36_max_deliv = atoi(getenv("MMCS_L36EV_MAX") ? : "16");
            if (!mmcs_l36_max_deliv) {
                mmcs_l36_max_deliv = 16;
            }
            mmcs_l36_armed = 1;
            fprintf(stderr, "MMCS-L36: post-exit requeue daemon armed "
                    "(cadence %ums, cap %u; stub %08x slot evt 0x2a0 "
                    "wired on first delivery)\n",
                    mmcs_l36_cadence_ms, mmcs_l36_max_deliv,
                    MMCS_L36_STUB_VA);
        }
    }
    /* L37: the KCall-exit lost-preempt CLASS daemon — slot idx 4
     * (evt 0x2C0) would collide with MMCS_L16EV list entries >= 4 */
    if (getenv("MMCS_L37EV")) {
        if (getenv("MMCS_L16EV")) {
            fprintf(stderr, "MMCS-L37: shares slot idx 4 (evt 0x2c0) "
                    "with MMCS_L16EV — drop L16EV; not arming L37\n");
        } else {
            mmcs_l37_cadence_ms =
                atoi(getenv("MMCS_L37EV_MS") ? : "2000");
            if (!mmcs_l37_cadence_ms) {
                mmcs_l37_cadence_ms = 2000;
            }
            mmcs_l37_max_deliv = atoi(getenv("MMCS_L37EV_MAX") ? : "16");
            if (!mmcs_l37_max_deliv) {
                mmcs_l37_max_deliv = 16;
            }
            mmcs_l37_armed = 1;
            fprintf(stderr, "MMCS-L37: lost-preempt class requeue daemon "
                    "armed (cadence %ums, cap %u; stub %08x slot evt "
                    "0x2c0 wired on first delivery)\n",
                    mmcs_l37_cadence_ms, mmcs_l37_max_deliv,
                    MMCS_L37_STUB_VA);
            if (getenv("MMCS_L41EV")) {
                mmcs_l41_armed = 1;
                fprintf(stderr, "MMCS-L41: told-waiter wait-return requeue "
                        "armed (the 0x9083b682 class resumes at its own "
                        "wait-return site 0x9083e24e)\n");
            }
        }
    }
    /* L52: the post-completion resched hand-off — slot idx 5
     * (evt 0x2E0) would collide with MMCS_L16EV list entries >= 5 */
    if (getenv("MMCS_L52EV")) {
        if (getenv("MMCS_L16EV")) {
            fprintf(stderr, "MMCS-L52: shares slot idx 5 (evt 0x2e0) "
                    "with MMCS_L16EV — drop L16EV; not arming L52\n");
        } else {
            mmcs_l52_cadence_ms =
                atoi(getenv("MMCS_L52EV_MS") ? : "2000");
            if (!mmcs_l52_cadence_ms) {
                mmcs_l52_cadence_ms = 2000;
            }
            mmcs_l52_max_deliv = atoi(getenv("MMCS_L52EV_MAX") ? : "4");
            if (!mmcs_l52_max_deliv) {
                mmcs_l52_max_deliv = 4;
            }
            mmcs_l52_armed = 1;
            fprintf(stderr, "MMCS-L52: post-completion resched hand-off "
                    "armed (cadence %ums, cap %u; stub %08x slot evt "
                    "0x2e0 wired on first delivery; the pCurTh-frozen-"
                    "at-epilogue class)\n",
                    mmcs_l52_cadence_ms, mmcs_l52_max_deliv,
                    MMCS_L52_STUB_VA);
        }
    }
    /* L53: the completion-helper spin chain-end restore — a pure
     * one-word write, no stub, no slot, no L16EV interaction */
    if (getenv("MMCS_L53EV")) {
        mmcs_l53_cadence_ms =
            atoi(getenv("MMCS_L53EV_MS") ? : "2000");
        if (!mmcs_l53_cadence_ms) {
            mmcs_l53_cadence_ms = 2000;
        }
        mmcs_l53_max_deliv = atoi(getenv("MMCS_L53EV_MAX") ? : "4");
        if (!mmcs_l53_max_deliv) {
            mmcs_l53_max_deliv = 4;
        }
        mmcs_l53_armed = 1;
        fprintf(stderr, "MMCS-L53: completion-helper spin chain-end "
                "restore armed (cadence %ums, cap %u; the cleanup-loop "
                "self-loop [E+16]:=0 class — no stub, no slot)\n",
                mmcs_l53_cadence_ms, mmcs_l53_max_deliv);
    }
    /* L54: the stale-pCurTh re-park wake — slot idx 7 (evt 0x320)
     * would collide with MMCS_L16EV list entries >= 4 (evt 0x300 is
     * reserved for the L18 self-registered ISR) */
    if (getenv("MMCS_L54EV")) {
        if (getenv("MMCS_L16EV")) {
            fprintf(stderr, "MMCS-L54: shares slot idx 7 (evt 0x320) "
                    "with MMCS_L16EV — drop L16EV; not arming L54\n");
        } else {
            mmcs_l54_cadence_ms =
                atoi(getenv("MMCS_L54EV_MS") ? : "2000");
            if (!mmcs_l54_cadence_ms) {
                mmcs_l54_cadence_ms = 2000;
            }
            mmcs_l54_max_deliv = atoi(getenv("MMCS_L54EV_MAX") ? : "4");
            if (!mmcs_l54_max_deliv) {
                mmcs_l54_max_deliv = 4;
            }
            mmcs_l54_armed = 1;
            fprintf(stderr, "MMCS-L54: stale-pCurTh re-park wake armed "
                    "(cadence %ums, cap %u; stub %08x slot evt 0x320 "
                    "wired on first delivery; the L47 satisfy for "
                    "tva==pcur in the dead-idle world)\n",
                    mmcs_l54_cadence_ms, mmcs_l54_max_deliv,
                    MMCS_L54_STUB_VA);
            if (getenv("MMCS_L55EV")) {
                fprintf(stderr, "MMCS-L54: L55EV also set — standing "
                        "down (the L55 multi-satisfy is a superset)\n");
                mmcs_l54_armed = 0;
            }
        }
    }
    /* L55: the WAIT-ALL chained dual-entry multi-satisfy — same slot
     * discipline as L54 (idx 7 / evt 0x320, the v9 stub shared) */
    if (getenv("MMCS_L55EV")) {
        if (getenv("MMCS_L16EV")) {
            fprintf(stderr, "MMCS-L55: shares slot idx 7 (evt 0x320) "
                    "with MMCS_L16EV — drop L16EV; not arming L55\n");
        } else {
            mmcs_l55_cadence_ms =
                atoi(getenv("MMCS_L55EV_MS") ? : "2000");
            if (!mmcs_l55_cadence_ms) {
                mmcs_l55_cadence_ms = 2000;
            }
            mmcs_l55_max_deliv = atoi(getenv("MMCS_L55EV_MAX") ? : "4");
            if (!mmcs_l55_max_deliv) {
                mmcs_l55_max_deliv = 4;
            }
            mmcs_l55_armed = 1;
            fprintf(stderr, "MMCS-L55: manual-reset delivery armed "
                    "(cadence %ums, cap %u; stub %08x slot evt 0x320 "
                    "wired on first delivery; the {8d,8e} stock shape "
                    "+ the ghost sig for the S203 cycling wait)\n",
                    mmcs_l55_cadence_ms, mmcs_l55_max_deliv,
                    MMCS_L54_STUB_VA);
        }
    }
    /* L56: the post-return sticky-orphan pulse — same slot
     * discipline as L54/L55 (idx 7 / evt 0x320, the v9 stub
     * shared; the channel guard keeps one delivery in flight) */
    if (getenv("MMCS_L56EV")) {
        if (getenv("MMCS_L16EV")) {
            fprintf(stderr, "MMCS-L56: shares slot idx 7 (evt 0x320) "
                    "with MMCS_L16EV — drop L16EV; not arming L56\n");
        } else {
            mmcs_l56_cadence_ms =
                atoi(getenv("MMCS_L56EV_MS") ? : "2000");
            if (!mmcs_l56_cadence_ms) {
                mmcs_l56_cadence_ms = 2000;
            }
            mmcs_l56_max_deliv = atoi(getenv("MMCS_L56EV_MAX") ? : "2");
            if (!mmcs_l56_max_deliv) {
                mmcs_l56_max_deliv = 2;
            }
            mmcs_l56_armed = 1;
            fprintf(stderr, "MMCS-L56: sticky-orphan pulse armed "
                    "(cadence %ums, cap %u; stub %08x slot evt 0x320 "
                    "wired on first delivery; the unmark + the walker "
                    "pulse + the L54 plants + the v9 wake for the "
                    "S205 post-return sibling)\n",
                    mmcs_l56_cadence_ms, mmcs_l56_max_deliv,
                    MMCS_L54_STUB_VA);
            if (getenv("MMCS_L57EV")) {
                mmcs_l57_armed = 1;
                fprintf(stderr, "MMCS-L57: interrupted-current requeue "
                        "armed (the L56 delivery plants the v10 stub: "
                        "after MakeRun(target), old := [0x88679894]; "
                        "old != target -> MakeRun(old) — the stock "
                        "preempt's missing requeue, S206)\n");
            }
        }
    }
    if (getenv("MMCS_L58EV")) {
        mmcs_l58_cadence_ms =
            atoi(getenv("MMCS_L58EV_MS") ? : "2000");
        if (!mmcs_l58_cadence_ms) {
            mmcs_l58_cadence_ms = 2000;
        }
        mmcs_l58_armed = 1;
        fprintf(stderr, "MMCS-L58: residual-sticky cleanup "
                "armed (cadence %ums, cap 8 objects; the "
                "post-return {8D&1,8E=1,+0x90=0} residue on "
                "pcur's waited object with the standing "
                "completed head -> [8E]:=0 once per object; "
                "the L55 plant interlocked — S207; independent "
                "of MMCS_L56EV)\n",
                mmcs_l58_cadence_ms);
    }
    if (getenv("MMCS_L59EV")) {
        mmcs_l59_cadence_ms =
            atoi(getenv("MMCS_L59EV_MS") ? : "2000");
        if (!mmcs_l59_cadence_ms) {
            mmcs_l59_cadence_ms = 2000;
        }
        mmcs_l59_armed = 1;
        fprintf(stderr, "MMCS-L59: completion-forward pulse armed "
                "(cadence %ums, cap 6 — one synthetic completion per "
                "cadence on the retired consumable create event; the "
                "counter walks to limit and the launch loop exits — "
                "S210, going forwards)\n",
                mmcs_l59_cadence_ms);
        if (getenv("MMCS_L60EV")) {
            mmcs_l60_armed = 1;
            fprintf(stderr, "MMCS-L60: SignalStarted synthesis armed "
                    "(table[10]+4 := 1 before each pulse — the s209 "
                    "decode: the stock advance needs the started bit "
                    "AND the event SET)\n");
        }
    }
    if (getenv("MMCS_L62EV")) {
        mmcs_l62_cadence_ms =
            atoi(getenv("MMCS_L62EV_MS") ? : "2000");
        if (!mmcs_l62_cadence_ms) {
            mmcs_l62_cadence_ms = 2000;
        }
        if (getenv("MMCS_L84CR")) {
            mmcs_l84cr_armed = 1;
            fprintf(stderr, "MMCS-L84CR: G4b create-release armed "
                    "(cadence %ums, cap %u; the dead-child SET pulse)\n",
                    mmcs_l84cr_cadence_ms, mmcs_l84cr_max_deliv);
        }
        if (getenv("MMCS_L84SR")) {
            /* Arm the L84 resume-frame synthesis (the S243 class: the
             * zeroed-stack waiters at the DoWait face; the synthesis
             * design = the static3 child's Variant A). */
            mmcs_l84sr_armed = 1;
            fprintf(stderr, "MMCS-L84SR: resume-frame synthesis armed "
                    "(cadence %ums, cap %u; the zeroed-frame waiters "
                    "at the DoWait face)\n",
                    mmcs_l84sr_cadence_ms, mmcs_l84sr_max_deliv);
        }
        mmcs_l62_max_deliv =
            atoi(getenv("MMCS_L62EV_MAX") ? : "2");
        if (!mmcs_l62_max_deliv) {
            mmcs_l62_max_deliv = 2;
        }
        mmcs_l62_diag = getenv("MMCS_L62EV_DIAG") != NULL;
        mmcs_l62_armed = 1;
        fprintf(stderr, "MMCS-L62: dead-owner crit release armed "
                "(cadence %ums, cap %u%s — the R23 m3-close shape: "
                "the OWNED crit {CINFO 908220a0, state 0x8000xxxx, "
                "lpcs on the D0 grave} + the queued BLOCKED heir at "
                "the enter face 90840814 -> the stock release writes "
                "+ the v9 wake; S213)\n",
                mmcs_l62_cadence_ms, mmcs_l62_max_deliv,
                mmcs_l62_diag ? ", DIAGNOSE-ONLY" : "");
    }
    if (getenv("MMCS_L64EV")) {
        mmcs_l64_cadence_ms =
            atoi(getenv("MMCS_L64EV_MS") ? : "2000");
        if (!mmcs_l64_cadence_ms) {
            mmcs_l64_cadence_ms = 2000;
        }
        mmcs_l64_max_deliv =
            atoi(getenv("MMCS_L64EV_MAX") ? : "2");
        if (!mmcs_l64_max_deliv) {
            mmcs_l64_max_deliv = 2;
        }
        mmcs_l64_diag = getenv("MMCS_L64EV_DIAG") != NULL;
        mmcs_l64_armed = 1;
        fprintf(stderr, "MMCS-L64: Pacific-event aftermath wake armed "
                "(cadence %ums, cap %u%s — the R24 generalized "
                "standing-completed lane: the BLOCKED generic-face "
                "waiter with the vendor completion pair {f1f8, "
                "t1fc=1000} whose object is an EVNT {CINFO 90822040, "
                "8E clear}; the v9 WAKE-ONLY, no plants; runs AFTER "
                "L56/L62 per the tick-order contract)\n",
                mmcs_l64_cadence_ms, mmcs_l64_max_deliv,
                mmcs_l64_diag ? ", DIAGNOSE-ONLY" : "");
    }
    /* L72: the post-park completion hand-off — shares slot idx 5
     * (evt 0x2E0) + the stub base with MMCS_L52EV (the shapes are
     * exclusive: L52 the FROZEN epilogue, L72 the BLOCKED
     * consumed-completion eval tail); both collide with
     * MMCS_L16EV list entries >= 5 */
    if (getenv("MMCS_L72EV")) {
        if (getenv("MMCS_L16EV")) {
            fprintf(stderr, "MMCS-L72: shares slot idx 5 (evt 0x2e0) "
                    "with MMCS_L16EV — drop L16EV; not arming L72\n");
        } else {
            mmcs_l72_cadence_ms =
                atoi(getenv("MMCS_L72EV_MS") ? : "2000");
            if (!mmcs_l72_cadence_ms) {
                mmcs_l72_cadence_ms = 2000;
            }
            mmcs_l72_max_deliv = atoi(getenv("MMCS_L72EV_MAX") ? : "2");
            if (!mmcs_l72_max_deliv) {
                mmcs_l72_max_deliv = 2;
            }
            mmcs_l72_armed = 1;
            fprintf(stderr, "MMCS-L72: post-park completion hand-off "
                    "armed (cadence %ums, cap %u; stub %08x slot evt "
                    "0x2e0 wired on first delivery; the pCurTh-BLOCKED "
                    "consumed-completion eval-tail class)\n",
                    mmcs_l72_cadence_ms, mmcs_l72_max_deliv,
                    MMCS_L72_STUB_VA);
        }
    }
    if (getenv("MMCS_L75TX") && !getenv("MMCS_L16EV")) {
        mmcs_l75ho_cadence_ms = atoi(getenv("MMCS_L75HO_MS") ? : "500");
        if (!mmcs_l75ho_cadence_ms) {
            mmcs_l75ho_cadence_ms = 500;
        }
        mmcs_l75ho_max_deliv = atoi(getenv("MMCS_L75HO_MAX") ? : "4");
        if (!mmcs_l75ho_max_deliv) {
            mmcs_l75ho_max_deliv = 4;
        }
        mmcs_l75ho_armed = 1;
        fprintf(stderr, "MMCS-L75TX: post-kill orphan hand-off armed "
                "(cadence %ums, cap %u; pCurTh := the orphan behind a killed "
                "zombie, then the standing MMCS_L72EV daemon delivers — needs "
                "MMCS_L72EV budget)\n",
                mmcs_l75ho_cadence_ms, mmcs_l75ho_max_deliv);
    }
    if (getenv("MMCS_L76EV") && !getenv("MMCS_L16EV")) {
        mmcs_l76_cadence_ms = atoi(getenv("MMCS_L76EV_MS") ? : "500");
        if (!mmcs_l76_cadence_ms) {
            mmcs_l76_cadence_ms = 500;
        }
        mmcs_l76_max_deliv = atoi(getenv("MMCS_L76EV_MAX") ? : "4");
        if (!mmcs_l76_max_deliv) {
            mmcs_l76_max_deliv = 4;
        }
        mmcs_l76_armed = 1;
        fprintf(stderr, "MMCS-L76: equal-priority starvation re-arm armed "
                "(cadence %ums, cap %u; the ONE-BYTE cNest [0x88679885] := 1 "
                "when a RUNNABLE equal/lower-prio band head starves behind a "
                "monopolist with pick==0 — the vendor KCall-return gate does "
                "the rest)\n",
                mmcs_l76_cadence_ms, mmcs_l76_max_deliv);
    }
    if (getenv("MMCS_L77EV") && !getenv("MMCS_L16EV")) {
        mmcs_l77_cadence_ms = atoi(getenv("MMCS_L77EV_MS") ? : "500");
        if (!mmcs_l77_cadence_ms) {
            mmcs_l77_cadence_ms = 500;
        }
        mmcs_l77_max_deliv = atoi(getenv("MMCS_L77EV_MAX") ? : "4");
        if (!mmcs_l77_max_deliv) {
            mmcs_l77_max_deliv = 4;
        }
        mmcs_l77_armed = 1;
        fprintf(stderr, "MMCS-L77: kill-path API-lock cleanup release armed "
                "(cadence %ums, cap %u; the ONE-WORD [pCurTh+0x164] := 0 "
                "when a DYING current thread (code 0xC000xxxx, st16 bit 8) "
                "holds a crit whose transfer condition stands false — the "
                "vendor zero-path exit completes the death)\n",
                mmcs_l77_cadence_ms, mmcs_l77_max_deliv);
    }
    if (getenv("MMCS_L78EV") && !getenv("MMCS_L16EV")) {
        mmcs_l78_cadence_ms = atoi(getenv("MMCS_L78EV_MS") ? : "500");
        if (!mmcs_l78_cadence_ms) {
            mmcs_l78_cadence_ms = 500;
        }
        mmcs_l78_max_deliv = atoi(getenv("MMCS_L78EV_MAX") ? : "4");
        if (!mmcs_l78_max_deliv) {
            mmcs_l78_max_deliv = 4;
        }
        mmcs_l78_armed = 1;
        fprintf(stderr, "MMCS-L78: lost-MakeRun requeue armed "
                "(cadence %ums, cap %u; the stock empty-queue head-path "
                "words {band head, pRunnable, dwKCRes} for a RUNNABLE-marked "
                "self-linked off-queue wait-face thread — the vendor idle-"
                "drain pick scan and switcher resume do the rest)\n",
                mmcs_l78_cadence_ms, mmcs_l78_max_deliv);
    }
    if (getenv("MMCS_L79EV") && !getenv("MMCS_L16EV")) {
        mmcs_l79_cadence_ms = atoi(getenv("MMCS_L79EV_MS") ? : "500");
        if (!mmcs_l79_cadence_ms) {
            mmcs_l79_cadence_ms = 500;
        }
        mmcs_l79_max_deliv = atoi(getenv("MMCS_L79EV_MAX") ? : "4");
        if (!mmcs_l79_max_deliv) {
            mmcs_l79_max_deliv = 4;
        }
        mmcs_l79_armed = 1;
        fprintf(stderr, "MMCS-L79: walker dead-owner loop-exit armed "
                "(cadence %ums, cap %u; the KData wait-node owner word "
                "[0x8867eaa0+4] := the runner's hTh + the requeue when a "
                "DYING BLOCKED runner sits at the termination-walker face "
                "and the node's owner names a PARKED thread — the vendor "
                "tail compare, exit call and node self-clear do the rest)\n",
                mmcs_l79_cadence_ms, mmcs_l79_max_deliv);
    }
    if (getenv("MMCS_L42KILL")) {
        mmcs_l42_cadence_ms = atoi(getenv("MMCS_L42KILL_MS") ? : "500");
        if (!mmcs_l42_cadence_ms) {            mmcs_l42_cadence_ms = 500;
        }
        mmcs_l42_armed = 1;
        fprintf(stderr, "MMCS-L42KILL: impossible-user-forward spin kill "
                "armed (cadence %ums, sustain 3, cap 4 dispatches; the "
                "90822dbe-class spin routes into the vendor kill "
                "continuation 9083be50)\n", mmcs_l42_cadence_ms);
    }
    /* L73: the churn livelock release — the stale sleep-node unlink */
    if (getenv("MMCS_L73EV")) {
        mmcs_l73_cadence_ms = atoi(getenv("MMCS_L73EV_MS") ? : "1000");
        if (!mmcs_l73_cadence_ms) {
            mmcs_l73_cadence_ms = 1000;
        }
        mmcs_l73_max_deliv = atoi(getenv("MMCS_L73EV_MAX") ? : "12");
        if (!mmcs_l73_max_deliv) {
            mmcs_l73_max_deliv = 4;
        }
        mmcs_l73_armed = 1;
        fprintf(stderr, "MMCS-L73: churn livelock release armed (cadence "
                "%ums, cap %u; the pCurTh self-linked-on-sleep-list class; "
                "host-side unlink [0x8867ef8c]/[th+0x144])\n",
                mmcs_l73_cadence_ms, mmcs_l73_max_deliv);
    }
    /* L74: the standing expiry reap (the S225 item (i) OR branch) */
    if (getenv("MMCS_L74EV")) {
        mmcs_l74_cadence_ms = atoi(getenv("MMCS_L74EV_MS") ? : "100");
        if (!mmcs_l74_cadence_ms) {
            mmcs_l74_cadence_ms = 100;
        }
        mmcs_l74_max_deliv = atoi(getenv("MMCS_L74EV_MAX") ? : "0");
        mmcs_l74_armed = 1;
        fprintf(stderr, "MMCS-L74: standing expiry reap armed (cadence %ums, "
                "cap %u = %s; the RUNNING+own-node-at-sleep-head signature "
                "at any tick flavor; drain1's only caller is the switcher "
                "- the fn2 lane refuted statically)\n",
                mmcs_l74_cadence_ms, mmcs_l74_max_deliv,
                mmcs_l74_max_deliv ? "capped" : "STANDING/uncapped");
    }
    /* L74CR: the reentrant API-set-lock deadlock break (S225 item (ii)) */
    if (getenv("MMCS_L74CR")) {
        mmcs_l74cr_cadence_ms = atoi(getenv("MMCS_L74CR_MS") ? : "2000");
        if (!mmcs_l74cr_cadence_ms) {
            mmcs_l74cr_cadence_ms = 2000;
        }
        mmcs_l74cr_max_deliv = atoi(getenv("MMCS_L74CR_MAX") ? : "2");
        if (!mmcs_l74cr_max_deliv) {
            mmcs_l74cr_max_deliv = 2;
        }
        mmcs_l74cr_diag = getenv("MMCS_L74CR_DIAG") != NULL;
        mmcs_l74cr_armed = 1;
        fprintf(stderr, "MMCS-L74CR: reentrant API-lock deadlock break "
                "armed (cadence %ums, cap %u%s; the double-dispatch-spill "
                "witness + the transfer [waiter r10+4] := waiter handle + "
                "the v9 wake)\n",
                mmcs_l74cr_cadence_ms, mmcs_l74cr_max_deliv,
                mmcs_l74cr_diag ? "; DIAG" : "");
    }
    /* L74S4: the set-84 slot stock-clear (S225 item (iii)) */
    if (getenv("MMCS_L74S4")) {
        mmcs_l74s4_armed = 1;
        fprintf(stderr, "MMCS-L74S4: set-84 slot stock-clear armed "
                "(one-shot; [0x8867eed0] := 0 on the zeroed byte-reversed "
                "block -> the dispatch's own null path returns 0, the "
                "stock dead-server outcome)\n");
    }
    if (getenv("MMCS_L26EV")) {
        if (getenv("MMCS_L16EV")) {
            fprintf(stderr, "MMCS-L26: shares slot idx 2 (evt 0x280) "
                    "with MMCS_L16EV — drop L16EV; not arming L26\n");
        } else {
            mmcs_l26_cadence_ms =
                atoi(getenv("MMCS_L26EV_MS") ? : "2000");
            if (!mmcs_l26_cadence_ms) {
                mmcs_l26_cadence_ms = 2000;
            }
            mmcs_l26_max_deliv = atoi(getenv("MMCS_L26EV_MAX") ? : "64");
            if (!mmcs_l26_max_deliv) {
                mmcs_l26_max_deliv = 64;
            }
            mmcs_l26_armed = 1;
            fprintf(stderr, "MMCS-L26: DoWait-orphan wake daemon armed "
                    "(cadence %ums, cap %u; stub %08x slot evt 0x280 "
                    "wired on first delivery)\n",
                    mmcs_l26_cadence_ms, mmcs_l26_max_deliv,
                    MMCS_L26_STUB_VA);
            if (getenv("MMCS_L26M")) {
                mmcs_l26m_armed = 1;
                fprintf(stderr, "MMCS-L26M: marked-entry guard armed "
                        "(skip the wedge class: wait entries whose "
                        "+0x18 type byte is 0xff)\n");
            }
        }
    }
    mmcs_l19_cadence_ms = atoi(getenv("MMCS_L19EV_MS") ? : "1000");
    if (!mmcs_l19_cadence_ms) {
        mmcs_l19_cadence_ms = 1000;
    }
    mmcs_l19_max_deliv = atoi(getenv("MMCS_L19EV_MAX") ? : "600");
    if (!mmcs_l19_max_deliv) {
        mmcs_l19_max_deliv = 600;
    }
    for (unsigned li = 0; li < ARRAY_SIZE(lists); li++) {
        const char *spec = getenv(lists[li].env);
        if (!spec) {
            continue;
        }
        char buf[256];
        snprintf(buf, sizeof buf, "%s", spec);
        int n_list = 0;
        for (char *tok = strtok(buf, ","); tok; tok = strtok(NULL, ",")) {
            unsigned long va = 0, ms = 0;
            int maxn = lists[li].v2 == 2 ? 3
                     : lists[li].v2 == 3 ? 2 : MMCS_L16_MAX;
            if (sscanf(tok, "%lx@%lu", &va, &ms) != 2 || !va
                || n_list >= maxn) {
                fprintf(stderr, "MMCS-L16: bad spec '%s'\n", tok);
                continue;
            }
            /* L19 skips index 6 (evt 0x300 — reserved for the real
             * self-registered vendor ISR) */
            int idx = lists[li].first + n_list;
            if (lists[li].v2 == 2 && n_list >= 2) {
                idx = 7;
            }
            struct mmcs_l16_ent *e = &mmcs_l16_ents[idx];
            e->evt_va = va;
            e->stub_va = lists[li].base + (idx - lists[li].first) * 0x100;
            e->evt_code = mmcs_l16_evts[idx];
            e->slot_pa = mmcs_l16_slots[idx];
            e->pending = 0;
            e->daemon = lists[li].v2 == 2;
            e->strikes = 0;
            e->ndeliv = 0;
            fprintf(stderr, "MMCS-%s: event %08lx scheduled @%lums "
                    "(stub %08x slot evt %03x v%s)\n",
                    lists[li].v2 == 2 ? "L19" : (lists[li].v2 == 3
                                                     ? "L19TH"
                                                     : (lists[li].v2
                                                            ? "L18"
                                                            : "L16")),
                    va, ms, e->stub_va, e->evt_code,
                    lists[li].v2 == 2 ? "daemon"
                    : (lists[li].v2 == 3 ? "thread" : (lists[li].v2
                                                       ? "2" : "1")));
            QEMUTimer *t = timer_new_ms(QEMU_CLOCK_VIRTUAL,
                                        lists[li].v2 == 2
                                            ? mmcs_l19ev_fire
                                            : (lists[li].v2 == 3
                                                   ? mmcs_l19th_fire
                                                   : (lists[li].v2
                                                          ? mmcs_l18ev_fire
                                                          : mmcs_l16ev_fire)),
                                        e);
            timer_mod(t, ms);
            n_list++;
        }
    }
}
