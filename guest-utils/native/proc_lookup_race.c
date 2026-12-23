/*
 * proc_lookup_race -- lookups in /proc/<pid> that race each other, or race the
 * process going away. Run by patches/tests/proc_lookup_race_smp.yaml, which
 * models /proc/self/plr_a, plr_b and (over the kernel's own file) status.
 *
 * race:  the first two lookups in a new process's directory, made at the same
 *        time by two threads. The driver hooks a directory on its first
 *        lookup, so this is the window where one lookup can miss the hook. A
 *        modelled name must be found every time, whoever wins.
 * dying: open the kernel's own `status` while its process exits. On 4.10 the
 *        kernel can report "no such file" after it filled in the dentry, and
 *        a driver that then fills it in again crashes the kernel.
 *
 * On a correct driver no outcome depends on timing: both phases do a fixed
 * number of tries, or stop early after a time limit, and only a wrong result
 * fails. A race needs 2 CPUs or a preemptible kernel (loongarch64); with one
 * CPU the program still runs and says so.
 *
 * Static, so lib_inject is not in the picture.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define RACE_TRIES  3000
#define RACE_SECS   60
#define DYING_TRIES 3000
#define DYING_SECS  60

static int dfd, ready, delay;
static const char *other;

static double now(void)
{
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec + t.tv_nsec / 1e9;
}

static void pin(int cpu)
{
	cpu_set_t set;

	CPU_ZERO(&set);
	CPU_SET(cpu, &set);
	sched_setaffinity(0, sizeof(set), &set);	/* fails on one CPU: fine */
}

static void spin(int n)
{
	for (volatile int i = 0; i < n; i++)
		;
}

/* Wait for the other thread, then for a random moment. */
static void line_up(int n)
{
	__atomic_add_fetch(&ready, 1, __ATOMIC_SEQ_CST);
	while (__atomic_load_n(&ready, __ATOMIC_SEQ_CST) < 2)
		sched_yield();
	spin(n);
}

/* 0 if @name in /proc/<own pid> opens, else the errno. */
static int try_open(const char *name)
{
	int fd = openat(dfd, name, O_RDONLY);

	if (fd < 0)
		return errno;
	close(fd);
	return 0;
}

static void *second(void *arg __attribute__((unused)))
{
	pin(1);
	line_up(delay);
	return (void *)(long)try_open(other);
}

/* One try, in a new process. Exits with the first errno seen, or 0. */
static void race_child(int d0, int d1)
{
	pthread_t t;
	void *r = NULL;
	int e;

	alarm(30);
	delay = d1;
	/* O_PATH: resolves the directory without looking anything up in it. */
	dfd = open("/proc/self", O_PATH | O_DIRECTORY);
	if (dfd < 0 || pthread_create(&t, NULL, second, NULL))
		_exit(255);
	pin(0);
	line_up(d0);
	e = try_open("plr_a");
	pthread_join(t, &r);
	_exit(e ? e : (int)(long)r);
}

static int race(const char *name)
{
	double end = now() + RACE_SECS;
	int i, st, bad = 0, err = 0;

	other = name;
	for (i = 0; i < RACE_TRIES && now() < end; i++) {
		int d0 = rand() % 400, d1 = rand() % 400;
		pid_t p = fork();

		if (!p)
			race_child(d0, d1);
		if (p < 0 || waitpid(p, &st, 0) != p || !WIFEXITED(st)) {
			printf("race(plr_a, %s): try %d: child failed\n", name, i);
			return 1;
		}
		if (WEXITSTATUS(st)) {
			bad++;
			err = WEXITSTATUS(st);
		}
	}
	printf("race(plr_a, %s): %d of %d tries failed", name, bad, i);
	if (bad)
		printf(" (last: %s)", strerror(err));
	printf("\n");
	return bad != 0;
}

/* @prime: make some other lookup the directory's first one. */
static int dying(int prime)
{
	double end = now() + DYING_SECS;
	int i, st, opened = 0;

	for (i = 0; i < DYING_TRIES && now() < end; i++) {
		int d = rand() % 3000, dir;
		char path[32];
		pid_t p, r;

		p = fork();
		if (!p) {
			pin(0);
			spin(d);
			_exit(0);
		}
		snprintf(path, sizeof(path), "/proc/%d", p);
		dir = open(path, O_PATH | O_DIRECTORY);
		r = fork();
		if (!r) {
			int e, ok = 0;

			alarm(30);
			pin(1);
			dfd = dir;
			if (prime)
				try_open("plr_none");
			for (int n = 0; n < 30; n++) {
				e = try_open("status");
				if (!e)
					ok = 1;
				else if (e != ESRCH && e != ENOENT)
					_exit(e);
			}
			_exit(ok ? 0 : 254);
		}
		waitpid(p, &st, 0);
		if (r < 0 || waitpid(r, &st, 0) != r || !WIFEXITED(st) ||
		    (WEXITSTATUS(st) && WEXITSTATUS(st) != 254)) {
			printf("dying(prime=%d): try %d: reader failed, wait status %#x\n",
			       prime, i, st);
			return 1;
		}
		opened += !WEXITSTATUS(st);
		close(dir);
	}
	printf("dying(prime=%d): %d tries, file seen in %d\n", prime, i, opened);
	return 0;
}

int main(void)
{
	int fail = 0;
	long cpus = sysconf(_SC_NPROCESSORS_ONLN);

	setvbuf(stdout, NULL, _IOLBF, 0);
	printf("cpus: %ld%s\n", cpus, cpus < 2 ? " (races only if the kernel is preemptible)" : "");
	fail |= race("plr_b");
	fail |= race("stat");
	fail |= dying(0);
	fail |= dying(1);
	printf("proc_lookup_race %s\n", fail ? "FAIL" : "PASS");
	return fail;
}
