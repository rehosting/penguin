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
 *
 * WHERE random.c CAN BLOCK, exhaustively -- every wait_event* in the file on
 * both trees, and which check below covers it. Kept here because "we tested
 * some paths" is how random_poll() stayed unpatched through several rounds of
 * asking whether the guest still stalls.
 *
 *   4.10  crng_wait_ready()               getrandom(2), flags 0
 *                                         -> getrandom_blocking
 *         _random_read()'s loop           /dev/random, getrandom(GRND_RANDOM)
 *                                         -> dev_random_read, getrandom_random
 *         add_hwgenerator_randomness()    kthread throttle, waits only while
 *                                         the pool is ABOVE the threshold, so
 *                                         an uncredited pool never waits and
 *                                         no guest syscall reaches it. Not a
 *                                         stall class here.
 *
 *   6.13  wait_for_random_bytes()         getrandom(2), /dev/random reads, and
 *                                         every in-kernel waiter -- they all
 *                                         funnel through this one loop
 *                                         -> getrandom_blocking, dev_random_read
 *         crng reseed kthread             periodic timer, not caller-visible
 *
 * random_poll() has no wait of its own: it registers on a wait queue and the
 * sleep happens in do_poll/do_select/ep_poll. It is still a stall, because the
 * mask it returns decides whether they sleep at all
 *   -> dev_random_poll, dev_random_select, dev_random_epoll
 *
 * And two interfaces that never block but never become satisfied either, so
 * anything looping on them spins instead of sleeping. Both are now gated on
 * random.mode: entropy_avail (checked by the shell half of the fixture) and
 * RNDGETENTCNT (-> rndgetentcnt_nonzero).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/select.h>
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

/* Same idea for the readiness calls, which take their own timeout rather than
 * needing the alarm. Kept below WAIT_SECONDS so a stuck ->poll shows up as a
 * timed-out poll() rather than as the alarm firing somewhere else. */
#define WAIT_MS 10000

/* getrandom(2) flags. Not taken from a header: the musl version in some of the
 * cross toolchains here predates GRND_INSECURE, and a probe that silently
 * skips a flag it cannot name is worse than one that spells the value out. */
#define GRND_NONBLOCK 0x0001
#define GRND_RANDOM   0x0002

/* linux/random.h is not uniformly present across these toolchains either. */
#ifndef RNDGETENTCNT
#define RNDGETENTCNT _IOR('R', 0x00, int)
#endif

/*
 * A read big enough to force the substituted paths to loop. Both trees fill
 * userspace from a 64-byte on-stack block, so every 32-byte read in this probe
 * exercises exactly one iteration -- a short-read or -EFAULT bug in the loop
 * itself is invisible until the request exceeds one block.
 */
#define BULK_BYTES 4096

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

/*
 * For things worth recording but not worth failing on: an interface the
 * random.mode patches deliberately do not touch, or one whose absence is a
 * property of the fixture rather than of the kernel. Printed so the run is
 * evidence about them either way, but never counted against the verdict.
 */
static void note(const char *name, const char *detail)
{
	printf("INFO %s%s%s\n", name, detail && *detail ? ": " : "",
	       detail ? detail : "");
	fflush(stdout);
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
	rc = syscall(SYS_getrandom, buf, sizeof(buf), GRND_NONBLOCK);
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

/*
 * getrandom(GRND_RANDOM). On 4.10 this is not a variant of the call above but a
 * different function entirely -- the syscall routes GRND_RANDOM straight into
 * _random_read(), skipping crng_wait_ready() -- so a fix that unblocks
 * getrandom(0) can leave this one wedged. On 6.13 both funnel through
 * get_random_bytes_user(); checking it there costs nothing and keeps one probe
 * meaningful on both trees.
 */
static void probe_getrandom_random(void)
{
	unsigned char buf[32];
	long rc;
	char detail[128];

	memset(buf, 0, sizeof(buf));
	timed_out = 0;
	alarm(WAIT_SECONDS);
	rc = syscall(SYS_getrandom, buf, sizeof(buf), GRND_RANDOM);
	alarm(0);

	if (timed_out || (rc < 0 && errno == EINTR)) {
		check("getrandom_random", 0, "blocked past the deadline");
		return;
	}
	if (rc != (long)sizeof(buf)) {
		snprintf(detail, sizeof(detail), "rc=%ld errno=%d", rc, errno);
		check("getrandom_random", 0, detail);
		return;
	}
	check("getrandom_random", 1, "");
	check("getrandom_random_nonzero", !all_zero(buf, sizeof(buf)), "");

	/* And its non-blocking form, which must answer rather than wait. */
	timed_out = 0;
	alarm(WAIT_SECONDS);
	rc = syscall(SYS_getrandom, buf, sizeof(buf),
		     GRND_RANDOM | GRND_NONBLOCK);
	alarm(0);

	if (timed_out) {
		check("getrandom_random_nonblock", 0, "blocked");
		return;
	}
	if (rc == (long)sizeof(buf) || (rc < 0 && errno == EAGAIN)) {
		check("getrandom_random_nonblock", 1, "");
		return;
	}
	snprintf(detail, sizeof(detail), "rc=%ld errno=%d", rc, errno);
	check("getrandom_random_nonblock", 0, detail);
}

/*
 * A read larger than one fill block, to make the substituted read paths
 * actually loop. Also the only check here that would catch the stock 4.10
 * behaviour of clamping /dev/random to SEC_XFER_SIZE (512) being reintroduced
 * on the unblocked path.
 */
static void probe_dev_random_bulk(void)
{
	static unsigned char buf[BULK_BYTES];
	char detail[128];
	size_t done = 0;
	int fd;

	fd = open("/dev/random", O_RDONLY);
	if (fd < 0) {
		snprintf(detail, sizeof(detail), "open errno=%d", errno);
		check("dev_random_bulk", 0, detail);
		return;
	}

	memset(buf, 0, sizeof(buf));
	timed_out = 0;
	alarm(WAIT_SECONDS);
	while (done < sizeof(buf)) {
		ssize_t rc = read(fd, buf + done, sizeof(buf) - done);

		if (rc <= 0)
			break;
		done += (size_t)rc;
	}
	alarm(0);
	close(fd);

	if (timed_out) {
		snprintf(detail, sizeof(detail), "blocked after %zu of %zu bytes",
			 done, sizeof(buf));
		check("dev_random_bulk", 0, detail);
		return;
	}
	if (done != sizeof(buf)) {
		snprintf(detail, sizeof(detail), "got %zu of %zu bytes",
			 done, sizeof(buf));
		check("dev_random_bulk", 0, detail);
		return;
	}
	check("dev_random_bulk", 1, "");

	/*
	 * Every 64-byte block must differ from the one before it. A loop that
	 * refills from a stale buffer, or forgets to advance its counter,
	 * returns the same block over and over -- which passes a length check
	 * and a non-zero check but is not random output.
	 */
	{
		size_t i;
		int repeated = 0;

		for (i = 64; i + 64 <= sizeof(buf); i += 64)
			if (memcmp(buf + i, buf + i - 64, 64) == 0)
				repeated = 1;
		check("dev_random_bulk_blocks_vary", !repeated, "");
	}
}

/*
 * O_NONBLOCK on /dev/random. On 6.13 this is its own patched guard in
 * random_read_iter(); on 4.10 it is _random_read()'s nonblock argument. Either
 * way the answer must be bytes or -EAGAIN, promptly.
 */
static void probe_dev_random_nonblock(void)
{
	unsigned char buf[32];
	char detail[128];
	ssize_t rc;
	int fd;

	fd = open("/dev/random", O_RDONLY | O_NONBLOCK);
	if (fd < 0) {
		snprintf(detail, sizeof(detail), "open errno=%d", errno);
		check("dev_random_nonblock", 0, detail);
		return;
	}

	timed_out = 0;
	alarm(WAIT_SECONDS);
	rc = read(fd, buf, sizeof(buf));
	alarm(0);
	close(fd);

	if (timed_out) {
		check("dev_random_nonblock", 0, "blocked despite O_NONBLOCK");
		return;
	}
	if (rc > 0 || (rc < 0 && errno == EAGAIN)) {
		check("dev_random_nonblock", 1, "");
		return;
	}
	snprintf(detail, sizeof(detail), "rc=%zd errno=%d", rc, errno);
	check("dev_random_nonblock", 0, detail);
}

/*
 * Readiness, via all three entry points into random_poll().
 *
 * This is the path the read-side fix does not reach. random_poll() computes its
 * mask independently -- on 4.10 from the input pool directly, not from anything
 * proc_do_entropy() reports -- and the only thing that wakes a waiter is
 * entropy actually being credited. So on a machine that never credits any, a
 * daemon that waits for readability before reading wedges exactly as hard as
 * one that reads directly, even with every read path unblocked.
 *
 * poll(), select() and epoll_wait() reach the same file_operations->poll
 * through three different kernel implementations, and real daemons use all
 * three, so all three are checked rather than assumed equivalent.
 */
static void probe_readiness(void)
{
	struct pollfd pfd;
	struct timeval tv;
	struct epoll_event ev;
	fd_set rfds;
	char detail[128];
	int fd, ep, n;

	fd = open("/dev/random", O_RDONLY);
	if (fd < 0) {
		snprintf(detail, sizeof(detail), "open errno=%d", errno);
		check("dev_random_poll", 0, detail);
		return;
	}

	pfd.fd = fd;
	pfd.events = POLLIN;
	pfd.revents = 0;
	n = poll(&pfd, 1, WAIT_MS);
	if (n > 0 && (pfd.revents & POLLIN))
		check("dev_random_poll", 1, "");
	else {
		snprintf(detail, sizeof(detail),
			 n == 0 ? "timed out after %dms" : "rc=%d", WAIT_MS);
		check("dev_random_poll", 0, detail);
	}

	FD_ZERO(&rfds);
	FD_SET(fd, &rfds);
	tv.tv_sec = WAIT_MS / 1000;
	tv.tv_usec = 0;
	n = select(fd + 1, &rfds, NULL, NULL, &tv);
	if (n > 0 && FD_ISSET(fd, &rfds))
		check("dev_random_select", 1, "");
	else {
		snprintf(detail, sizeof(detail),
			 n == 0 ? "timed out after %dms" : "rc=%d", WAIT_MS);
		check("dev_random_select", 0, detail);
	}

	ep = epoll_create1(0);
	if (ep < 0) {
		/* Not the thing under test; say so rather than failing. */
		snprintf(detail, sizeof(detail), "epoll_create1 errno=%d", errno);
		note("dev_random_epoll_skipped", detail);
		close(fd);
		return;
	}
	memset(&ev, 0, sizeof(ev));
	ev.events = EPOLLIN;
	ev.data.fd = fd;
	if (epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev) != 0) {
		snprintf(detail, sizeof(detail), "epoll_ctl errno=%d", errno);
		check("dev_random_epoll", 0, detail);
		close(ep);
		close(fd);
		return;
	}
	memset(&ev, 0, sizeof(ev));
	n = epoll_wait(ep, &ev, 1, WAIT_MS);
	if (n > 0 && (ev.events & EPOLLIN))
		check("dev_random_epoll", 1, "");
	else {
		snprintf(detail, sizeof(detail),
			 n == 0 ? "timed out after %dms" : "rc=%d", WAIT_MS);
		check("dev_random_epoll", 0, detail);
	}
	close(ep);
	close(fd);
}

/*
 * /dev/urandom has never blocked, so this is not a stall check: it is the one
 * interface firmware already relies on, and the deterministic mode substitutes
 * its output too. Reading it here catches a substitution that breaks the path
 * that always worked.
 */
static void probe_dev_urandom(void)
{
	unsigned char first[32], second[32];
	char detail[128];
	ssize_t rc;
	int fd;

	fd = open("/dev/urandom", O_RDONLY);
	if (fd < 0) {
		snprintf(detail, sizeof(detail), "open errno=%d", errno);
		check("dev_urandom_read", 0, detail);
		return;
	}

	timed_out = 0;
	alarm(WAIT_SECONDS);
	rc = read(fd, first, sizeof(first));
	if (rc == (ssize_t)sizeof(first))
		rc = read(fd, second, sizeof(second));
	alarm(0);
	close(fd);

	if (timed_out || rc != (ssize_t)sizeof(second)) {
		snprintf(detail, sizeof(detail), "%src=%zd errno=%d",
			 timed_out ? "blocked, " : "", rc, errno);
		check("dev_urandom_read", 0, detail);
		return;
	}
	check("dev_urandom_read", 1, "");
	check("dev_urandom_nonzero", !all_zero(first, sizeof(first)), "");
	check("dev_urandom_varies",
	      memcmp(first, second, sizeof(first)) != 0, "");
}

/*
 * In-kernel randomness, which the patches deliberately leave alone: reading
 * this file goes through get_random_bytes(), not through any substituted path,
 * so ephemeral ports, hash seeds and canaries keep real values. Two distinct
 * UUIDs confirm that choice still holds -- if this ever started returning the
 * substituted stream, the deterministic mode would have leaked into kernel
 * internals.
 */
static void probe_kernel_randomness(void)
{
	char first[64], second[64];
	ssize_t r1, r2;
	int fd;

	fd = open("/proc/sys/kernel/random/uuid", O_RDONLY);
	if (fd < 0) {
		/* A property of the fixture's /proc, not of the kernel patch. */
		note("kernel_uuid_skipped", "not readable");
		return;
	}
	timed_out = 0;
	alarm(WAIT_SECONDS);
	r1 = read(fd, first, sizeof(first) - 1);
	close(fd);
	fd = open("/proc/sys/kernel/random/uuid", O_RDONLY);
	r2 = fd < 0 ? -1 : read(fd, second, sizeof(second) - 1);
	alarm(0);
	if (fd >= 0)
		close(fd);

	if (timed_out) {
		check("kernel_uuid", 0, "blocked past the deadline");
		return;
	}
	if (r1 <= 0 || r2 <= 0) {
		note("kernel_uuid_skipped", "short read");
		return;
	}
	first[r1] = '\0';
	second[r2] = '\0';
	check("kernel_uuid", 1, "");
	check("kernel_uuid_varies", strcmp(first, second) != 0, "");
}

/*
 * RNDGETENTCNT, the ioctl counterpart of entropy_avail. Both report the same
 * pool, and a daemon looping on either one waiting for a threshold spins for
 * the lifetime of the machine on a pool nothing ever credits -- so both are
 * gated on random.mode and both must answer.
 *
 * The count is always printed, because the number is the evidence. A failing
 * ioctl is reported as INFO rather than FAIL: that is a property of how
 * /dev/random is modelled in a given project, not of the kernel patch. A
 * *successful* ioctl reporting zero is a real failure, since every read path
 * in this probe just came back unblocked from the same pool.
 */
static void probe_entropy_count(void)
{
	char detail[128];
	int fd, cnt = -1;

	fd = open("/dev/random", O_RDONLY);
	if (fd < 0) {
		note("rndgetentcnt_skipped", "open failed");
		return;
	}
	if (ioctl(fd, RNDGETENTCNT, &cnt) != 0) {
		snprintf(detail, sizeof(detail), "ioctl errno=%d", errno);
		close(fd);
		note("rndgetentcnt_skipped", detail);
		return;
	}
	close(fd);
	snprintf(detail, sizeof(detail), "%d bits", cnt);
	note("rndgetentcnt", detail);
	check("rndgetentcnt_nonzero", cnt > 0, cnt > 0 ? "" : detail);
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
	probe_getrandom_random();
	probe_dev_random();
	probe_dev_random_bulk();
	probe_dev_random_nonblock();
	probe_readiness();
	probe_dev_urandom();
	probe_kernel_randomness();
	probe_entropy_count();

	printf("getrandom_probe %s (%d failure%s)\n",
	       failures ? "FAIL" : "PASS", failures, failures == 1 ? "" : "s");
	return failures ? 1 : 0;
}
