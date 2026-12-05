#ifndef HW_SH4_SH7777_H
#define HW_SH4_SH7777_H
/* SH7777-class peripherals for the MMCS E12 machine: CMT/DMA block at
 * 0xFFC08000, INTC banks at 0xFFC4xxxx, CPG (PLL-lock status) at
 * 0xFFE70000. Implemented in hw/sh4/sh7777.c. sh7777_init() has no caller
 * in the machine; only the PIO view of the banks is wired (MMCS_PIO). */
#include "hw/irq.h"
void sh7777_init(qemu_irq cpu_irq);
/* card 07: the four 0xFFC4x000 port banks with bank 0 bit 8 (the SYS.dll
 * SYS_PIOThread hardware check) reading 1 from reset; pending/mask of the
 * other bits as in sh7777_init's banks. */
void sh7777_pio_init(void);
void mmcs_chanflash_init(void);
/* MMCS fork (L35/Linux lane): drafted SDHI0/1 host-controller model
 * (car-research emul-drafts/mmcs-sdhi.c; env MMCS_SDHI, default off) */
void mmcs_sdhi_init(void);
/* MMCS fork (input lane, 2026-11-19): the SCIF1 Micon injector
 * (hw/sh4/mmcs-input.c; env MMCS_INPUT, default off) */
void mmcs_input_init(void);
/* MMCS fork (GPS lane, 2026-12-03): the GPS receiver block UART at
 * 0xFFE4A000 + block RAM 0xFFE4A400 (hw/sh4/mmcs-gps.c; env MMCS_GPS,
 * default off) */
void mmcs_gps_init(void);

/* trace helper (MMCS fork; used by mmcs-chanflash.c too) */
int sh7777_trace(void);
#endif
