/*
 * MMCS PPSH responder (L82/S378, the static28's spec).
 *
 * The host-side PPFS endpoint: the shell's console (the PPSH
 * desktop console — "con" via \Release) answered INSIDE the
 * emulator. The relfsd's PPFS byte machine calls KernelIoControl
 * (coredll ord 557) with three EDBG ioctls:
 *   SEND  0x1010024  (CTL_CODE(HAL, 9))
 *   RECV  0x1010028  (CTL_CODE(HAL, 10))
 *   PROBE 0x10100CC  (CTL_CODE(HAL, 51) = IOCTL_EDBG_IS_STARTED)
 * The kernel's KITL stack owns the real wire (unmodeled); this
 * responder attaches at the interception (helper.c's hook) and
 * answers host-side.
 *
 * The frame law (cefs.c:20-88, the mirror):
 *   AA 55 55 AA | opcode:u16le | length:u16le | data | cksum:u8 | 5A A5 0A 1A
 *   - opcode+length ride as ONE 32-bit LE word: cmd = (len<<16)|op
 *   - length = 4 (the word) + data + 1 (cksum); data = length - 5
 *   - cksum = ~(sum(word + data)) & 0xFF  (write emits ^0xFF)
 *   - replies echo the opcode; bit15 of the reply = failure
 * Opcodes: init 0x0001, openW 0x001A, open 0x0002, read 0x0004,
 * write 0x0005, close 0x0003, debug-string 0x000F (fire-and-forget).
 *
 * Handlers: init -> 0x000A0001; open("con") -> fd -2 (HCONSOLE);
 * open(other) -> -1 (fail-soft); write(-2, buf) -> the SCIF TX;
 * read(-2) -> the SCIF RX queue (NEVER -1: the EOF guard);
 * close -> 0.
 *
 * Env: MMCS_PPSH=1 arms the lane (the intercept hook checks).
 */

#include "qemu/osdep.h"
#include "cpu.h"
#include "exec/cpu-all.h"
#include "hw/sh4/mmcs-ppsh.h"

#define PPSH_SYNC0 0xAA
#define PPSH_SYNC1 0x55
#define PPSH_END0  0x5A
#define PPSH_END1  0xA5

static int ppsh_armed;
static int ppsh_trace;

/* the pending reply (the turn machine: one frame in flight) */
static uint8_t ppsh_reply[2048];
static int ppsh_reply_len;

/* the console fd (the HCONSOLE) */
#define PPSH_FD_CONSOLE (-2)

/* ---- the frame codec ------------------------------------------------ */

static int ppsh_cksum_ok(const uint8_t *f, int flen)
{
    /* f: the full frame incl sync..trailer; the window = word+data */
    unsigned sum = 0;
    int i, dlen = flen - 4 - 1 - 4 - 4; /* sync(4) word(4) data cksum(1) tail(4) */
    if (dlen < 0) {
        return 0;
    }
    for (i = 4; i < 4 + 4 + dlen; i++) {
        sum += f[i];
    }
    return (~sum & 0xFF) == f[4 + 4 + dlen];
}

/* parse the request frame; return 0 ok, <0 bad */
int mmcs_ppsh_parse(const uint8_t *f, int flen,
                    uint16_t *opcode, const uint8_t **data, int *dlen)
{
    if (flen < 13 || f[0] != PPSH_SYNC0 || f[1] != PPSH_SYNC1 ||
        f[2] != PPSH_SYNC1 || f[3] != PPSH_SYNC0) {
        return -1;
    }
    uint16_t len = f[4] | (f[5] << 8);
    *opcode = f[6] | (f[7] << 8);
    int d = len - 5;
    if (d < 0 || 13 + d != flen) {
        return -2;
    }
    if (f[9 + d] != PPSH_END0 || f[10 + d] != PPSH_END1 ||
        f[11 + d] != 0x0A || f[12 + d] != 0x1A) {
        return -3;
    }
    if (!ppsh_cksum_ok(f, flen)) {
        return -4;
    }
    *data = f + 8;
    *dlen = d;
    return 0;
}

/* build a reply frame into ppsh_reply */
static void ppsh_reply_build(uint16_t opcode, const uint8_t *data, int dlen)
{
    uint8_t *f = ppsh_reply;
    unsigned sum = 0;
    int n = 0, i;
    uint16_t len = 4 + dlen + 1;

    f[n++] = PPSH_SYNC0; f[n++] = PPSH_SYNC1;
    f[n++] = PPSH_SYNC1; f[n++] = PPSH_SYNC0;
    f[n++] = len & 0xff; f[n++] = len >> 8;
    f[n++] = opcode & 0xff; f[n++] = opcode >> 8;
    for (i = 4; i < 8; i++) {
        sum += f[i];
    }
    for (i = 0; i < dlen; i++) {
        f[n] = data[i];
        sum += f[n];
        n++;
    }
    f[n++] = (~sum) & 0xFF;
    f[n++] = PPSH_END0; f[n++] = PPSH_END1;
    f[n++] = 0x0A; f[n++] = 0x1A;
    ppsh_reply_len = n;
}

/* ---- the turn machine ------------------------------------------------ */

/* feed a SEND blob (the request frame); produce the pending reply */
void mmcs_ppsh_on_send(const uint8_t *req, int reqlen)
{
    uint16_t op;
    const uint8_t *d;
    int dlen, rc;

    if (!ppsh_armed) {
        return;
    }
    rc = mmcs_ppsh_parse(req, reqlen, &op, &d, &dlen);
    if (rc < 0) {
        if (ppsh_trace) {
            fprintf(stderr, "MMCS-PPSH: bad frame rc=%d len=%d\n", rc, reqlen);
        }
        return; /* no reply (the guest will time out and retry) */
    }
    switch (op) {
    case 0x0001: { /* init */
        static const uint8_t ans[4] = { 0x01, 0x00, 0x0A, 0x00 };
        ppsh_reply_build(op, ans, 4);      /* 0x000A0001 LE */
        break;
    }
    case 0x0002:    /* open */
    case 0x001A: {  /* openW */
        /* data: the name (the "con"?) + flags; we answer by name */
        int is_con = (dlen >= 3 && d[0] == 'c' && d[1] == 'o' && d[2] == 'n');
        uint32_t fd = is_con ? (uint32_t)PPSH_FD_CONSOLE : 0xFFFFFFFFu;
        uint8_t ans[4];
        memcpy(ans, &fd, 4);
        ppsh_reply_build(op, ans, 4);
        if (ppsh_trace) {
            fprintf(stderr, "MMCS-PPSH: open %.*s -> fd %d\n",
                    dlen, (const char *)d, (int)(int32_t)fd);
        }
        break;
    }
    case 0x0005: {  /* write: the fd + the buffer -> the serial */
        int32_t fd = 0;
        if (dlen >= 4) {
            memcpy(&fd, d, 4);
        }
        if (fd == PPSH_FD_CONSOLE && dlen > 4) {
            /* the banner/console output -> the host stderr (the tape) */
            fwrite(d + 4, 1, dlen - 4, stderr);
            fflush(stderr);
        }
        {
            uint8_t ans[4] = { 0 };
            uint32_t n = (dlen > 4) ? (uint32_t)(dlen - 4) : 0;
            memcpy(ans, &n, 4);
            ppsh_reply_build(op, ans, 4);
        }
        break;
    }
    case 0x0004: {  /* read: the fd + the wanted -> the RX (0 = poll) */
        uint8_t ans[4] = { 0 };  /* count 0 (the 1 Hz poll continues) */
        ppsh_reply_build(op, ans, 4);
        break;
    }
    case 0x0003: {  /* close */
        uint8_t ans[4] = { 0 };
        ppsh_reply_build(op, ans, 4);
        break;
    }
    case 0x000F:   /* debug-string: fire-and-forget */
    default:
        ppsh_reply_len = 0;
        return;
    }
    if (ppsh_trace) {
        fprintf(stderr, "MMCS-PPSH: op %04x -> reply %d B\n", op, ppsh_reply_len);
    }
}

/* the RECV: the pending reply's bytes (0 = nothing) */
int mmcs_ppsh_on_recv(uint8_t *out, int outmax)
{
    int n = ppsh_reply_len;
    if (!ppsh_armed || n <= 0 || outmax < n) {
        return 0;
    }
    memcpy(out, ppsh_reply, n);
    ppsh_reply_len = 0;
    return n;
}

/* the PROBE (IOCTL_EDBG_IS_STARTED): 1 */
int mmcs_ppsh_is_started(void)
{
    return ppsh_armed;
}

int mmcs_ppsh_armed(void)
{
    return ppsh_armed;
}

void mmcs_ppsh_init(void)
{
    if (!getenv("MMCS_PPSH")) {
        return;
    }
    ppsh_armed = 1;
    ppsh_trace = !!getenv("MMCS_PPSH_TRACE");
    fprintf(stderr, "MMCS: PPSH responder armed (the console via the "
            "PPFS wire; fd -2 = HCONSOLE)\n");
}
