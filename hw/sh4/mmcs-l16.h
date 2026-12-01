/*
 * MMCS fork (device split lane, 2026-11-30 — peer review M2c, split #9
 * = the survey's rank-5 LAST): the L16/L18/L19 event-arming family —
 * mmcs_l16_boot_parse (the machine's daemon-arming hub) + the HDEVT/
 * L16/L18 slot machinery + the L19 wake-cadence engine — extracted
 * VERBATIM from hw/sh4/mmcs.c (pure code motion). The channel struct
 * (struct mmcs_l16_ent) stays declared in mmcs-l7xev.h (the declaration
 * of record since split #8); the per-daemon STATE stays owned by mmcs.c
 * (the vmstate copies + tick counters read/write it) and is extern'd
 * below per the pollsys register-file pattern.
 *
 * Implementation: hw/sh4/mmcs-l16.c. The arming call site (the L16-family
 * env gate in mmcs.c's init) stays verbatim.
 */
#ifndef HW_SH4_MMCS_L16_H
#define HW_SH4_MMCS_L16_H

#include "qemu/osdep.h"
#include "hw/sh4/mmcs-l7xev.h"   /* the channel + the L7x state externs */

/* the arming hub + the slot/wake machinery */
void mmcs_l16_boot_parse(void);
void mmcs_l16_slot_restore(void *opaque);
void mmcs_l18ev_fire(void *opaque);
void mmcs_l19ev_fire(void *opaque);
void mmcs_l19th_fire(void *opaque);
void mmcs_l16ev_fire(void *opaque);
void mmcs_l19_scan(void);
void mmcs_l19_signature(uint8_t *out);

/* the L16/L18 slot tables + the stubs (owned here) */
extern const uint32_t mmcs_l16_evts[MMCS_L16_MAX];
extern const uint32_t mmcs_l16_slots[MMCS_L16_MAX];
extern uint8_t mmcs_l16_stub[];
extern uint8_t mmcs_l18_stub[];

#define MMCS_L32_STUB_VA   0xBF00EC00
#define MMCS_L36_STUB_VA   0xBF00ED00
#define MMCS_L37_STUB_VA   0xBF00EE00
#define MMCS_L52_STUB_VA   0xBF00E400
#define MMCS_L26_STUB_VA   0xBF00E200

/* the L19 movement-sig cells (owned here) */
struct mmcs_l19_sig_cell { uint32_t pa; };
/* the cells count x 4 (see the .c's table; the count is fixed) */
#define MMCS_L19_NSIG 60  /* 15 cells x 4 (see the .c's table) */
extern const struct mmcs_l19_sig_cell mmcs_l19_sig_cells[];
extern uint8_t mmcs_l19_sig[];
#define MMCS_L19_NSIG_DECLARED 1

/* the L19/L26/L32/L36/L37 + the L41..L64 + the L74S4 state (owned by
 * mmcs.c; vmstate-copied + tick-serviced there) */
extern int mmcs_l19_armed;
extern uint32_t mmcs_l19_cadence_ms;
extern uint32_t mmcs_l19_max_deliv;
extern int mmcs_l19_sig_have;
extern uint32_t mmcs_l19_total;
extern int mmcs_l26_armed;
extern uint32_t mmcs_l26_cadence_ms;
extern uint32_t mmcs_l26_max_deliv;
extern int mmcs_l26m_armed;
extern int mmcs_l32_armed;
extern uint32_t mmcs_l32_cadence_ms;
extern uint32_t mmcs_l32_max_deliv;
extern int mmcs_l36_armed;
extern uint32_t mmcs_l36_cadence_ms;
extern uint32_t mmcs_l36_max_deliv;
extern int mmcs_l37_armed;
extern uint32_t mmcs_l37_cadence_ms;
extern uint32_t mmcs_l37_max_deliv;
extern int mmcs_l41_armed;
extern int mmcs_l42_armed;
extern uint32_t mmcs_l42_cadence_ms;
extern uint32_t mmcs_l46_armed;
extern uint32_t mmcs_l46_cadence_ms;
extern uint32_t mmcs_l47_armed;
extern uint32_t mmcs_l47_cadence_ms;
extern uint32_t mmcs_l47_max_deliv;
extern uint32_t mmcs_l50_armed;
extern uint32_t mmcs_l50_cadence_ms;
extern uint32_t mmcs_l50_max_lines;
extern int mmcs_l52_armed;
extern uint32_t mmcs_l52_cadence_ms;
extern uint32_t mmcs_l52_max_deliv;
extern int mmcs_l53_armed;
extern uint32_t mmcs_l53_cadence_ms;
extern uint32_t mmcs_l53_max_deliv;
extern int mmcs_l54_armed;
extern uint32_t mmcs_l54_cadence_ms;
extern uint32_t mmcs_l54_max_deliv;
extern int mmcs_l55_armed;
extern uint32_t mmcs_l55_cadence_ms;
extern uint32_t mmcs_l55_max_deliv;
extern uint32_t mmcs_l55dbg_armed;
extern int mmcs_l56_armed;
extern uint32_t mmcs_l56_cadence_ms;
extern uint32_t mmcs_l56_max_deliv;
extern int mmcs_l57_armed;
extern int mmcs_l58_armed;
extern uint32_t mmcs_l58_cadence_ms;
extern int mmcs_l59_armed;
extern uint32_t mmcs_l59_cadence_ms;
extern int mmcs_l60_armed;
extern int mmcs_l62_armed;
extern uint32_t mmcs_l62_cadence_ms;
extern int mmcs_l62_diag;
extern uint32_t mmcs_l62_max_deliv;
extern int mmcs_l64_armed;
extern uint32_t mmcs_l64_cadence_ms;
extern int mmcs_l64_diag;
extern uint32_t mmcs_l64_max_deliv;
extern int mmcs_l74s4_armed;
extern uint32_t mmcs_l72_cadence_ms;
extern uint32_t mmcs_l73_cadence_ms;
extern uint32_t mmcs_l74_cadence_ms;
extern uint32_t mmcs_l74cr_cadence_ms;
extern uint32_t mmcs_l75ho_cadence_ms;
extern uint32_t mmcs_l76_cadence_ms;
extern uint32_t mmcs_l77_cadence_ms;
extern uint32_t mmcs_l78_cadence_ms;
extern uint32_t mmcs_l79_cadence_ms;
extern uint32_t mmcs_l84cr_cadence_ms;
extern uint32_t mmcs_l84sr_cadence_ms;
extern uint32_t mmcs_l19_nopick;
extern uint32_t mmcs_l19_quiet;
void mmcs_l46_scan(void);
void mmcs_l47_scan(void);

#endif /* HW_SH4_MMCS_L16_H */
