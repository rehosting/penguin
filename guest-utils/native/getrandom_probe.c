/*
 * getrandom_probe -- regression probe for penguin#918.
 *
 * A guest that calls blocking getrandom(2) or reads /dev/random before the
 * CRNG is seeded blocks *forever* under emulation: an emulated machine
 * generates almost no interrupt entropy and nothing credits the pool. The
 * failure is silent -- the daemon starts, does not crash, stays in the process
 * list, and simply never binds.
 *
 * This probe exercises the paths the IGLOO random.mode patches touch and
 * reports one line per check. Every wait is bounded by an alarm(2), so a
 * regression shows up as a FAIL on a named check rather than as the whole
 * test-target run hitting its timeout -- which would bury the result among
 * every other test that never got to run.
 *
 * Built static on purpose: lib_inject must not be in the picture when the
 * thing under test is a syscall's blocking behaviour.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef SYS_getrandom
/* musl exposes SYS_getrandom on every arch Penguin targets; if a toolchain
 * ever does not, fail loudly at build time rather than silently skipping. */
#error "SYS_getrandom is not defined for this target"
#endif

/* Generous: we are distinguishing "returns" from "never returns", not
 * measuring latency, and the guest runs under emulation. */
#define WAIT_SECONDS 15

static volatile sig_atomic_t timed_out;

static void on_alarm(int sig)
{
	(void)sig;
	timed_out = 1;
}

static int failures;

static void check(const char *name, int ok, const char *detail)
{
	printf("%s %s%s%s\n", ok ? "PASS" : "FAIL", name,
	       detail && *detail ? ": " : "", detail ? detail : "");
	fflush(stdout);
	if (!ok)
		failures++;
}

static int all_zero(const unsigned char *p, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++)
		if (p[i])
			return 0;
	return 1;
}

/* Blocking getrandom(2): flags 0. This is the call in the issue. */
static void probe_getrandom_blocking(void)
{
	unsigned char buf[32];
	long rc;
	char detail[128];

	memset(buf, 0, sizeof(buf));
	timed_out = 0;
	alarm(WAIT_SECONDS);
	rc = syscall(SYS_getrandom, buf, sizeof(buf), 0);
	alarm(0);

	if (timed_out || (rc < 0 && errno == EINTR)) {
		check("getrandom_blocking", 0, "blocked past the deadline");
		return;
	}
	if (rc != (long)sizeof(buf)) {
		snprintf(detail, sizeof(detail), "rc=%ld errno=%d", rc, errno);
		check("getrandom_blocking", 0, detail);
		return;
	}
	check("getrandom_blocking", 1, "");

	/*
	 * A substituted stream that hands back a fixed block is a different bug
	 * with the same shape: a guest deriving two nonces gets one value twice
	 * and can spin on a uniqueness retry loop.
	 */
	check("getrandom_nonzero", !all_zero(buf, sizeof(buf)), "");
}

/* GRND_NONBLOCK must still report honestly rather than hang. */
static void probe_getrandom_nonblock(void)
{
	unsigned char buf[32];
	long rc;
	char detail[128];

	timed_out = 0;
	alarm(WAIT_SECONDS);
	rc = syscall(SYS_getrandom, buf, sizeof(buf), 0x0001 /* GRND_NONBLOCK */);
	alarm(0);

	if (timed_out) {
		check("getrandom_nonblock", 0, "GRND_NONBLOCK blocked");
		return;
	}
	/* Either it succeeded or it said EAGAIN. Both are correct; hanging is not. */
	if (rc == (long)sizeof(buf) || (rc < 0 && errno == EAGAIN)) {
		check("getrandom_nonblock", 1, "");
		return;
	}
	snprintf(detail, sizeof(detail), "rc=%ld errno=%d", rc, errno);
	check("getrandom_nonblock", 0, detail);
}

/*
 * /dev/random: the other half of the issue. Pre-5.18 kernels serve this from
 * the blocking pool, which under emulation is never credited.
 */
static void probe_dev_random(void)
{
	unsigned char first[32], second[32];
	ssize_t rc;
	char detail[128];
	int fd;

	/*
	 * Under the alarm as well: opening a character device does not block,
	 * but the probe's contract is that nothing here can outlive the
	 * deadline, and a wrong pseudofile model could make this a fifo.
	 */
	timed_out = 0;
	alarm(WAIT_SECONDS);
	fd = open("/dev/random", O_RDONLY);
	alarm(0);
	if (fd < 0) {
		snprintf(detail, sizeof(detail), "%s errno=%d",
			 timed_out ? "open blocked past the deadline" : "open",
			 errno);
		check("dev_random_open", 0, detail);
		return;
	}

	memset(first, 0, sizeof(first));
	timed_out = 0;
	alarm(WAIT_SECONDS);
	rc = read(fd, first, sizeof(first));
	alarm(0);

	if (timed_out || (rc < 0 && errno == EINTR)) {
		check("dev_random_read", 0, "blocked past the deadline");
		close(fd);
		return;
	}
	if (rc <= 0) {
		snprintf(detail, sizeof(detail), "rc=%zd errno=%d", rc, errno);
		check("dev_random_read", 0, detail);
		close(fd);
		return;
	}
	check("dev_random_read", 1, "");
	check("dev_random_nonzero", !all_zero(first, (size_t)rc), "");

	/* Successive reads must differ -- see the retry-loop note above. */
	memset(second, 0, sizeof(second));
	timed_out = 0;
	alarm(WAIT_SECONDS);
	rc = read(fd, second, sizeof(second));
	alarm(0);
	close(fd);

	if (timed_out || rc <= 0) {
		check("dev_random_second_read", 0, "blocked or short");
		return;
	}
	check("dev_random_second_read", 1, "");
	check("dev_random_varies",
	      memcmp(first, second, (size_t)rc) != 0, "");
}

int main(void)
{
	struct sigaction sa;

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = on_alarm;
	/* Deliberately no SA_RESTART: the alarm has to *interrupt* the blocking
	 * syscall, which is the whole mechanism for turning a wedge into a
	 * FAIL. */
	if (sigaction(SIGALRM, &sa, NULL) != 0) {
		printf("FAIL sigaction: errno=%d\n", errno);
		return 1;
	}

	probe_getrandom_blocking();
	probe_getrandom_nonblock();
	probe_dev_random();

	printf("getrandom_probe %s (%d failure%s)\n",
	       failures ? "FAIL" : "PASS", failures, failures == 1 ? "" : "s");
	return failures ? 1 : 0;
}
