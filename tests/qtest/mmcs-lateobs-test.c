/*
 * MMCS fork qtest (card 05, 2026-12-06): the two late-boot observability
 * knobs of target/sh4/helper.c superh_cpu_do_interrupt:
 *
 *   MMCS_EXCTRACE_FROM=<n>  the exception tape opens at the n-th fault-class
 *                           exception; the index in brackets is the ordinal
 *                           from reset, printed or not. Unset, "", "0" (or
 *                           anything that does not parse as a number) = off
 *                           = the stock first-4000-lines tape.
 *   MMCS_ICOUNT_TAG         " icount=<n>" (icount_get_raw()) appended to the
 *                           SYSCALL, KSLOT, KAPIFIX garbage-dispatch and
 *                           MMCS-BLFAULT lines. On unless "0"; default off,
 *                           and then every line's bytes are the stock ones.
 *
 * Two bare machines, no firmware:
 *  - mmcs: the boot ROM stub jumps to the OS entry, where the flash is all
 *    zero; the first instruction raises 0x180 with SR.BL set, and the stock
 *    path re-executes it forever (card 09's test). That is one exception per
 *    iteration, and MMCS_BLFAULT_N=K makes the emulator exit at exactly the
 *    K-th: a deterministic exception count. 0x180 is outside
 *    MMCS_EXCTRACE's default scope, so the mmcs tests set
 *    MMCS_EXCTRACE_ALL=1. (The default scope -- the fault classes -- is
 *    proven on the real standing boot: the card 05 report's tape.)
 * libqtest's own `-accel qtest` never runs a vCPU: every machine starts with
 * `-accel tcg -S` (the trailing `-accel qtest` of the libqtest command line
 * then fails to initialise and is ignored).
 *
 * Not reachable on a bare machine: the SYSCALL line (it needs pc odd or
 * >= 0xffff0000 at the fault; the reset fault sits at the OS entry) and the
 * KSLOT and KAPIFIX garbage-dispatch lines (they need the fork's arming in
 * hw/sh4/mmcs.c and a booted guest). All three share mmcs_icount_tag() with
 * the MMCS-BLFAULT line tested here, and the card 05 report proves them on
 * the real standing boot. (shix was tried for a crafted-code fault and
 * dropped: its reset fetch does not see the "-bios" bytes.)
 */
#include "qemu/osdep.h"
#include "libqtest-single.h"

#define EXIT_BLFAULT 7

static const char *const KNOBS[] = {
    "MMCS_EXCTRACE", "MMCS_EXCTRACE_ALL", "MMCS_EXCTRACE_FROM",
    "MMCS_EXCCTX", "MMCS_ICOUNT_TAG", "MMCS_SYSTRACE",
    "MMCS_BLFAULT", "MMCS_BLFAULT_N", "MMCS_BLFAULT_PAUSE",
    "MMCS_BLFAULT_EXITCODE",
};

static void set_or_unset(const char *name, const char *value)
{
    if (value) {
        g_setenv(name, value, true);
    } else {
        g_unsetenv(name);
    }
}

/* every knob of this file off (NULL), then the ones a test names */
static void set_knobs(const char *exctrace, const char *all, const char *from,
                      const char *tag, const char *blfault, const char *blfault_n)
{
    size_t i;

    for (i = 0; i < G_N_ELEMENTS(KNOBS); i++) {
        g_unsetenv(KNOBS[i]);
    }
    set_or_unset("MMCS_EXCTRACE", exctrace);
    set_or_unset("MMCS_EXCTRACE_ALL", all);
    set_or_unset("MMCS_EXCTRACE_FROM", from);
    set_or_unset("MMCS_ICOUNT_TAG", tag);
    set_or_unset("MMCS_BLFAULT", blfault);
    set_or_unset("MMCS_BLFAULT_N", blfault_n);
    /* every BLFAULT exit of this file has the same expected status */
    set_or_unset("MMCS_BLFAULT_EXITCODE", blfault ? "7" : NULL);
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

    logdir = g_dir_make_tmp("mmcs-lateobs-XXXXXX", &err);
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

static void boot_mmcs(const char *extra)
{
    gchar *cmd = g_strdup_printf("-machine mmcs -S -accel tcg %s",
                                 extra ? extra : "");

    qtest_start(cmd);
    g_free(cmd);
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

/* poll query-status until it is `want` (NULL: never, within `ms`) */
static gchar *wait_status(const char *want, guint ms)
{
    int64_t end = g_get_monotonic_time() + ms * G_TIME_SPAN_MILLISECOND;
    gchar *st = g_strdup("");

    while (g_get_monotonic_time() < end && g_strcmp0(st, want) != 0) {
        g_free(st);
        st = run_status();
        if (g_strcmp0(st, want) != 0) {
            g_usleep(10 * 1000);
        }
    }
    return st;
}

/* `cont`, then `stop` after a moment: the tape of a world that loops.
 * Returns the emulator's status at the end (it must be "paused": a knob of
 * this file never stops or ends the emulator unless MMCS_BLFAULT does).
 *
 * `cont` is asked for until the run state really is "running": with `-S`
 * the emulator starts in "prelaunch", and a `stop` that arrives while the
 * state still reads that way is ignored (do_vm_stop only acts on a running
 * emulator) -- seen once in a first version of this test. The guest's
 * masked faults ask for a reset at every iteration, so the QMP channel
 * also carries a RESET event per fault; none of that is a reply. */
static gchar *run_briefly(guint ms)
{
    gchar *st = g_strdup("");
    int tries;

    for (tries = 0; tries < 10 && g_strcmp0(st, "running") != 0; tries++) {
        qtest_qmp(global_qtest, "{'execute': 'cont'}");
        g_free(st);
        st = wait_status("running", 200);
    }
    g_assert_cmpstr(st, ==, "running");
    g_usleep(ms * 1000);
    qtest_qmp(global_qtest, "{'execute': 'stop'}");
    g_free(st);
    st = wait_status("paused", 2000);
    g_assert_cmpstr(st, ==, "paused");
    return st;
}

/* `cont` without waiting for its reply: the emulator may exit before the
 * main loop answers it */
static void cont_nowait(void)
{
    qtest_qmp_send(global_qtest, "{'execute': 'cont'}");
}

/* the ordinals of the MMCS-EXCTRACE lines of a tape, in order */
static GArray *exctrace_indices(const char *err)
{
    GArray *idx = g_array_new(false, false, sizeof(long));
    const char *p = err;

    while ((p = strstr(p, "MMCS-EXCTRACE[")) != NULL) {
        char *end;
        long v = strtol(p + strlen("MMCS-EXCTRACE["), &end, 10);

        g_assert_cmpint(*end, ==, ']');
        g_array_append_val(idx, v);
        p = end;
    }
    return idx;
}

/* the tape is [first], [first + 1], ... with no gap and at most 4000 lines */
static void check_window(const char *err, long first)
{
    GArray *idx = exctrace_indices(err);
    long i, n = idx->len;

    g_assert_cmpint(n, >=, 1);
    g_assert_cmpint(n, <=, 4000);
    for (i = 0; i < n; i++) {
        g_assert_cmpint(g_array_index(idx, long, i), ==, first + i);
    }
    g_array_free(idx, true);
}

static void check_no_exctrace(const char *err)
{
    g_assert_null(strstr(err, "MMCS-EXCTRACE["));
}

/* --- MMCS_EXCTRACE_FROM on mmcs (the 0x180 reset fault, ALL scope) --- */

static void check_from(const char *value, long first)
{
    gchar *err;

    set_knobs("1", "1", value, NULL, NULL, NULL);
    capture_begin();
    boot_mmcs(NULL);
    err = run_briefly(300);
    g_free(err);
    err = capture_end();
    check_window(err, first);
    g_free(err);
    qtest_end();
}

static void test_from_off_unset(void)
{
    check_from(NULL, 0);
}

static void test_from_off_empty(void)
{
    check_from("", 0);
}

static void test_from_off_zero(void)
{
    check_from("0", 0);
}

/* a value that does not parse as a number is off, not a surprise window */
static void test_from_off_text(void)
{
    check_from("late", 0);
}

static void test_from_off_negative(void)
{
    check_from("-5", 0);
}

static void test_from_1500(void)
{
    check_from("1500", 1500);
}

/* a window that never opens: nothing printed, the world untouched */
static void test_from_beyond(void)
{
    gchar *err;

    set_knobs("1", "1", "2000000000", NULL, NULL, NULL);
    capture_begin();
    boot_mmcs(NULL);
    err = run_briefly(300);
    g_free(err);
    err = capture_end();
    check_no_exctrace(err);
    g_free(err);
    qtest_end();
}

/* the exact count: MMCS_BLFAULT_N=40 ends the emulator at the 40th
 * fault = the 40th exception, so the ordinals are 0..39 and nothing else */
static gchar *boot_40(const char *from)
{
    gchar *err;

    set_knobs("1", "1", from, NULL, "1", "40");
    capture_begin();
    boot_mmcs(NULL);
    qtest_set_expected_status(global_qtest, EXIT_BLFAULT);
    cont_nowait();
    g_assert_true(wait_exited());
    err = capture_end();
    g_assert_nonnull(strstr(err, "MMCS-BLFAULT: fault 40 taken with SR.BL "
                          "set -- exiting"));
    qtest_end();                /* exit status 7 is the expected one */
    return err;
}

static void check_40(const char *from, long first, long nlines)
{
    gchar *err = boot_40(from);
    GArray *idx = exctrace_indices(err);
    long i;

    g_assert_cmpint(idx->len, ==, nlines);
    for (i = 0; i < nlines; i++) {
        g_assert_cmpint(g_array_index(idx, long, i), ==, first + i);
    }
    g_array_free(idx, true);
    g_free(err);
}

static void test_from_exact_off(void)
{
    check_40(NULL, 0, 40);
}

static void test_from_exact_30(void)
{
    check_40("30", 30, 10);
}

static void test_from_exact_39(void)
{
    check_40("39", 39, 1);
}

static void test_from_exact_40(void)
{
    check_40("40", 40, 0);
}

/* --- MMCS_ICOUNT_TAG on the MMCS-BLFAULT lines (mmcs) --- */

static void check_blfault_tag(const char *value, const char *extra,
                              long want_icount)
{
    gchar *err, *p, *q;
    long v1, v2;

    set_knobs(NULL, NULL, NULL, value, "1", NULL);
    capture_begin();
    boot_mmcs(extra);
    qtest_set_expected_status(global_qtest, EXIT_BLFAULT);
    cont_nowait();
    g_assert_true(wait_exited());
    err = capture_end();
    qtest_end();                /* exit status 7 is the expected one */

    g_assert_nonnull(strstr(err, "MMCS-BLFAULT[1] ctx r0="));
    if (want_icount < 0) {
        /* off: the stock bytes, and no tag anywhere */
        g_assert_nonnull(strstr(err, "pcur=00000000 sleep=0 inj=0\n"));
        g_assert_nonnull(strstr(err, "dbr=00000000 banked_r15=00000000\n"));
        g_assert_null(strstr(err, "icount="));
    } else {
        p = strstr(err, "pcur=00000000 sleep=0 inj=0 icount=");
        g_assert_nonnull(p);
        v1 = strtol(p + strlen("pcur=00000000 sleep=0 inj=0 icount="), &q, 10);
        g_assert_cmpint(*q, ==, '\n');
        p = strstr(err, "banked_r15=00000000 icount=");
        g_assert_nonnull(p);
        v2 = strtol(p + strlen("banked_r15=00000000 icount="), &q, 10);
        g_assert_cmpint(*q, ==, '\n');
        g_assert_cmpint(v1, ==, v2);
        g_assert_cmpint(v1, >=, want_icount);
    }
    g_free(err);
}

static void test_tag_off_unset(void)
{
    check_blfault_tag(NULL, NULL, -1);
}

static void test_tag_off_empty(void)
{
    check_blfault_tag("", NULL, -1);
}

static void test_tag_off_zero(void)
{
    check_blfault_tag("0", NULL, -1);
}

/* on, without -icount: the counter never moves; the tag is still there */
static void test_tag_on_no_icount(void)
{
    check_blfault_tag("1", NULL, 0);
}

/* on, with -icount: a live count -- the boot ROM stub's three instructions
 * and the faulting one were executed before the fault was reported */
static void test_tag_on_icount(void)
{
    check_blfault_tag("1", "-icount shift=1,sleep=off", 1);
}

int main(int argc, char *argv[])
{
    g_test_init(&argc, &argv, NULL);
    qtest_add_func("/mmcs/lateobs/exctrace-from/off-unset",
                   test_from_off_unset);
    qtest_add_func("/mmcs/lateobs/exctrace-from/off-empty",
                   test_from_off_empty);
    qtest_add_func("/mmcs/lateobs/exctrace-from/off-zero",
                   test_from_off_zero);
    qtest_add_func("/mmcs/lateobs/exctrace-from/off-text",
                   test_from_off_text);
    qtest_add_func("/mmcs/lateobs/exctrace-from/off-negative",
                   test_from_off_negative);
    qtest_add_func("/mmcs/lateobs/exctrace-from/1500", test_from_1500);
    qtest_add_func("/mmcs/lateobs/exctrace-from/beyond", test_from_beyond);
    qtest_add_func("/mmcs/lateobs/exctrace-from/exact-off",
                   test_from_exact_off);
    qtest_add_func("/mmcs/lateobs/exctrace-from/exact-30",
                   test_from_exact_30);
    qtest_add_func("/mmcs/lateobs/exctrace-from/exact-39",
                   test_from_exact_39);
    qtest_add_func("/mmcs/lateobs/exctrace-from/exact-40",
                   test_from_exact_40);
    qtest_add_func("/mmcs/lateobs/icount-tag/off-unset", test_tag_off_unset);
    qtest_add_func("/mmcs/lateobs/icount-tag/off-empty", test_tag_off_empty);
    qtest_add_func("/mmcs/lateobs/icount-tag/off-zero", test_tag_off_zero);
    qtest_add_func("/mmcs/lateobs/icount-tag/on-no-icount",
                   test_tag_on_no_icount);
    qtest_add_func("/mmcs/lateobs/icount-tag/on-icount", test_tag_on_icount);
    return g_test_run();
}
