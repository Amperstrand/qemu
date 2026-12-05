/*
 * MMCS fork qtest (card 09, 2026-12-05): MMCS_BLFAULT -- a fault taken while
 * SR.BL is set becomes visible and finite (target/sh4/helper.c
 * superh_cpu_do_interrupt, the masked-exception path). Env MMCS_BLFAULT, on
 * unless "0"; default off.
 *
 * THE REACHER needs no firmware. SR.BL is set at reset (superh_cpu_reset:
 * MD|RB|BL) and the boot ROM stub at physical 0 (hw/sh4/mmcs.c, the non-MLD
 * branch) jumps to the OS entry 0x908066b0, where the flash is all zero
 * without the loader: the first instruction the vCPU executes raises the
 * illegal-instruction exception 0x180 with BL set -- the stock path, at the
 * first vCPU instruction after `cont`. libqtest's own `-accel qtest` never
 * runs a vCPU, so every machine here starts with `-accel tcg -S` (the
 * trailing `-accel qtest` of the libqtest command line then fails to
 * initialise and is ignored).
 *
 * THE CONTRACT:
 *   - off (unset, "" or "0"): the stock path. The same instruction is
 *     re-executed forever: the emulator stays up and "running" and prints
 *     nothing
 *   - on: the first MMCS_BLFAULT_N faults (default 8) each print one
 *     MMCS-BLFAULT[n] line (pc, spc, ssr, expevt, INTEVT, sr, tea, r15, the
 *     nesting byte at 0x88679885, pr, pCurTh, the guest time); the first
 *     one adds a ctx line with the register file; then the vCPU stops:
 *       . MMCS_BLFAULT_PAUSE unset/0: exit(MMCS_BLFAULT_EXITCODE, default 3)
 *       . MMCS_BLFAULT_PAUSE=1: the VM stops in run state guest-panicked
 *         and the emulator stays up
 */
#include "qemu/osdep.h"
#include "libqtest-single.h"

#define EXIT_DEFAULT 3

static void set_or_unset(const char *name, const char *value)
{
    if (value) {
        g_setenv(name, value, true);
    } else {
        g_unsetenv(name);
    }
}

/* the knob shape of one machine (NULL: unset) */
static void set_knobs(const char *blfault, const char *n, const char *pause,
                      const char *exitcode)
{
    set_or_unset("MMCS_BLFAULT", blfault);
    set_or_unset("MMCS_BLFAULT_N", n);
    set_or_unset("MMCS_BLFAULT_PAUSE", pause);
    set_or_unset("MMCS_BLFAULT_EXITCODE", exitcode);
}

/* one bare machine, vCPU held at reset: set_knobs() then capture_begin()
 * BEFORE this (the emulator inherits fd 2 at spawn) */
static void boot(void)
{
    qtest_start("-machine mmcs -S -accel tcg");
}

/* QEMU's stderr is inherited, so fd 2 of THIS process is pointed at a file
 * for the span of a test: everything the emulator reports lands there */
static int stderr_saved = -1;
static gchar *logdir;
static gchar *logpath;

static void capture_begin(void)
{
    GError *err = NULL;
    int fd;

    logdir = g_dir_make_tmp("mmcs-blfault-XXXXXX", &err);
    g_assert_no_error(err);
    logpath = g_build_filename(logdir, "qemu.err", NULL);
    fd = g_open(logpath, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    g_assert_cmpint(fd, >=, 0);
    fflush(stderr);
    stderr_saved = dup(2);
    g_assert_cmpint(stderr_saved, >=, 0);
    dup2(fd, 2);
    close(fd);
}

static gchar *capture_end(void)
{
    gchar *out = NULL;

    fflush(stderr);
    dup2(stderr_saved, 2);
    close(stderr_saved);
    stderr_saved = -1;
    g_file_get_contents(logpath, &out, NULL, NULL);
    g_unlink(logpath);
    g_rmdir(logdir);
    g_free(logpath);
    g_free(logdir);
    return out ? out : g_strdup("");
}

static bool wait_exited(void)
{
    int64_t end = g_get_monotonic_time() + 10 * G_TIME_SPAN_SECOND;

    while (g_get_monotonic_time() < end) {
        if (!qtest_probe_child(global_qtest)) {
            return true;
        }
        g_usleep(20 * 1000);
    }
    return false;
}

static gchar *run_status(void)
{
    QDict *rsp = qtest_qmp(global_qtest, "{'execute': 'query-status'}");
    QDict *ret = qdict_get_qdict(rsp, "return");
    gchar *st = ret ? g_strdup(qdict_get_try_str(ret, "status")) : NULL;

    qobject_unref(rsp);
    return st ? st : g_strdup("");
}

/* `cont` without waiting for its reply: the emulator may exit before the
 * main loop answers it */
static void cont_nowait(void)
{
    qtest_qmp_send(global_qtest, "{'execute': 'cont'}");
}

static void check_line(const char *err, int n)
{
    gchar *pat = g_strdup_printf("MMCS-BLFAULT[%d] t=", n);

    g_assert_nonnull(strstr(err, pat));
    g_free(pat);
}

static void check_no_line(const char *err, int n)
{
    gchar *pat = g_strdup_printf("MMCS-BLFAULT[%d] ", n);

    g_assert_null(strstr(err, pat));
    g_free(pat);
}

/* on, the default shape: 8 lines + the ctx line, then exit(3) */
static void test_exit_default(void)
{
    uint32_t entry;
    gchar *pat, *err;

    set_knobs("1", NULL, NULL, NULL);
    capture_begin();
    boot();
    /* the boot ROM's jump target (its literal pool at +4): where the fault
     * must be */
    entry = qtest_readl(global_qtest, 4);
    g_assert_cmphex(entry, >, 0x80000000u);
    qtest_set_expected_status(global_qtest, EXIT_DEFAULT);
    cont_nowait();
    g_assert_true(wait_exited());
    err = capture_end();

    g_assert_nonnull(strstr(err, "MMCS-BLFAULT[1] ctx r0="));
    pat = g_strdup_printf("pc=%08x spc=00000000 ssr=00000000 expevt=180 "
                          "expreg=000 intevt=000 sr=700000f0 ", entry);
    g_assert_nonnull(strstr(err, pat));
    g_free(pat);
    g_assert_nonnull(strstr(err, "r15=00000000 nest=00 pr=00000000 "
                          "pcur=00000000 sleep=0 inj=0\n"));
    for (int i = 1; i <= 8; i++) {
        check_line(err, i);
    }
    check_no_line(err, 9);
    g_assert_nonnull(strstr(err, "MMCS-BLFAULT: fault 8 taken with SR.BL "
                          "set -- exiting"));
    g_free(err);
    qtest_end();                /* exit status 3 is the expected one */
}

/* MMCS_BLFAULT_N bounds the lines; the stop follows the N-th */
static void test_exit_n(void)
{
    gchar *err;

    set_knobs("1", "2", NULL, NULL);
    capture_begin();
    boot();
    qtest_set_expected_status(global_qtest, EXIT_DEFAULT);
    cont_nowait();
    g_assert_true(wait_exited());
    err = capture_end();

    check_line(err, 1);
    check_line(err, 2);
    check_no_line(err, 3);
    g_assert_nonnull(strstr(err, "MMCS-BLFAULT: fault 2 taken with SR.BL "
                          "set -- exiting"));
    g_free(err);
    qtest_end();
}

/* MMCS_BLFAULT_EXITCODE is the exit status */
static void test_exit_code(void)
{
    set_knobs("1", NULL, NULL, "7");
    boot();
    qtest_set_expected_status(global_qtest, 7);
    cont_nowait();
    g_assert_true(wait_exited());
    qtest_end();                /* exit status 7 is the expected one */
}

/* MMCS_BLFAULT_PAUSE=1: the run state becomes guest-panicked and the
 * emulator stays up (gdb/QMP can read the frozen world) */
static void test_pause(void)
{
    gchar *st, *err;
    int64_t end = g_get_monotonic_time() + 5 * G_TIME_SPAN_SECOND;

    set_knobs("1", NULL, "1", NULL);
    capture_begin();
    boot();
    qtest_qmp(global_qtest, "{'execute': 'cont'}");
    st = g_strdup("");
    while (g_get_monotonic_time() < end) {
        g_free(st);
        st = run_status();
        if (g_strcmp0(st, "guest-panicked") == 0) {
            break;
        }
        g_usleep(20 * 1000);
    }
    g_assert_cmpstr(st, ==, "guest-panicked");
    g_free(st);
    g_assert_true(qtest_probe_child(global_qtest));
    err = capture_end();

    check_line(err, 1);
    g_assert_nonnull(strstr(err, "vCPU stop requested "
                          "(RUN_STATE_GUEST_PANICKED)"));
    g_assert_null(strstr(err, " -- exiting"));
    g_free(err);
    qtest_end();                /* SIGTERM is served: status 0 */
}

/* the stock path, kept: unset, "" and "0" are off */
static void check_stock(const char *value)
{
    gchar *st, *err;

    set_knobs(value, NULL, NULL, NULL);
    capture_begin();
    boot();
    qtest_qmp(global_qtest, "{'execute': 'cont'}");
    g_usleep(300 * 1000);
    g_assert_true(qtest_probe_child(global_qtest));   /* still looping */
    st = run_status();
    g_assert_cmpstr(st, ==, "running");
    g_free(st);
    err = capture_end();
    g_assert_null(strstr(err, "MMCS-BLFAULT"));
    g_free(err);
    qtest_end();                /* SIGTERM is served: status 0 */
}

static void test_off_unset(void)
{
    check_stock(NULL);
}

static void test_off_empty(void)
{
    check_stock("");
}

static void test_off_zero(void)
{
    check_stock("0");
}

int main(int argc, char *argv[])
{
    g_test_init(&argc, &argv, NULL);
    qtest_add_func("/mmcs/blfault/exit-default", test_exit_default);
    qtest_add_func("/mmcs/blfault/exit-n", test_exit_n);
    qtest_add_func("/mmcs/blfault/exit-code", test_exit_code);
    qtest_add_func("/mmcs/blfault/pause", test_pause);
    qtest_add_func("/mmcs/blfault/off-unset", test_off_unset);
    qtest_add_func("/mmcs/blfault/off-empty", test_off_empty);
    qtest_add_func("/mmcs/blfault/off-zero", test_off_zero);
    return g_test_run();
}
