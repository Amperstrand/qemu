#ifndef HW_SH4_MMCS_PPSH_H
#define HW_SH4_MMCS_PPSH_H

/* MMCS PPSH responder (L82/S378) — the console via the PPFS wire */

int mmcs_ppsh_armed(void);
void mmcs_ppsh_init(void);
int mmcs_ppsh_parse(const uint8_t *f, int flen,
                    uint16_t *opcode, const uint8_t **data, int *dlen);
void mmcs_ppsh_on_send(const uint8_t *req, int reqlen);
int mmcs_ppsh_on_recv(uint8_t *out, int outmax);
int mmcs_ppsh_is_started(void);

#endif
