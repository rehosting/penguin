/*
 * Check send_hypercall requests whose memory the host cannot read at once.
 *
 *   test_hypercall_memory evicted N   N requests. Each one is first made right
 *       after another process has pushed our pages out of a small TLB (MIPS).
 *   test_hypercall_memory unmapped    requests with addresses that are not
 *       mapped, which must fail and not end the run.
 *
 * The host side is pyplugins/testing/hypercall_memory_test.py.
 */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define MAGIC_VALUE 0xb335a535 // crc32("send_hypercall")
#include "hypercall.h"

#define NARGS 4
#define ARG_SIZE 3000
#define PRESSURE_PAGES 512
#define EXPECT_RET 7

static char pressure[PRESSURE_PAGES * HC_PAGE];
static int to_child[2], from_child[2];

static void require(bool condition, const char *s)
{
	if (!condition) {
		perror(s);
		exit(1);
	}
}

/* Another process: use many pages each time we are asked to. */
static void child(void)
{
	char c;
	while (read(to_child[0], &c, 1) == 1) {
		for (int i = 0; i < PRESSURE_PAGES; i++)
			((volatile char *)pressure)[i * HC_PAGE]++;
		if (write(from_child[1], &c, 1) != 1)
			break;
	}
	_exit(0);
}

static void *map(size_t size)
{
	void *p = mmap(NULL, size, PROT_READ | PROT_WRITE,
		       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	require(p != MAP_FAILED, "mmap");
	return p;
}

static unsigned long one_try(void **s, int len)
{
	return igloo_hypercall3(MAGIC_VALUE, MAGIC_VALUE, (unsigned long)s, len);
}

static int evicted(int n)
{
	int len = NARGS + 3, retried = 0, bad = 0;
	void **s = map(HC_PAGE);
	char *args = map(NARGS * ARG_SIZE), *num = map(HC_PAGE);
	char *out = map(HC_OUTPUT_SIZE);

	s[0] = "hcmem";
	s[1] = num;
	for (int i = 0; i < NARGS; i++) {
		s[2 + i] = args + i * ARG_SIZE;
		memset(s[2 + i], 'a' + i, ARG_SIZE - 1);
	}
	s[len - 1] = out;

	require(!pipe(to_child) && !pipe(from_child), "pipe");
	pid_t pid = fork();
	require(pid >= 0, "fork");
	if (!pid) {
		close(to_child[1]);
		child();
	}
	for (int i = 0; i < n; i++) {
		char c = 0, want[32];
		sprintf(num, "%d", i);
		snprintf(want, sizeof(want), "ok %d ", i);
		memset(out, 0, HC_OUTPUT_SIZE);
		require(write(to_child[1], &c, 1) == 1, "write");
		require(read(from_child[0], &c, 1) == 1, "read");

		unsigned long ret = one_try(s, len);
		if ((uint32_t)ret == RETRY) {
			retried++;
			ret = hc(MAGIC_VALUE, s, len);
		}
		if ((int)ret != EXPECT_RET || strncmp(out, want, strlen(want)) ||
		    strlen(out) != HC_OUTPUT_SIZE - 1) {
			if (bad++ < 5)
				printf("evicted: call %d returned %d, output '%.20s'\n",
				       i, (int)ret, out);
		}
	}
	close(to_child[1]);
	printf("evicted: %d calls, %d asked to retry, %d wrong\n", n, retried, bad);
	return bad != 0;
}

/* Keep calling while asked to, like hc(), but without touching the memory. */
static int call_until_answered(const char *what, void **s, int len)
{
	int tries = 0;
	unsigned long ret;
	do {
		ret = one_try(s, len);
	} while (++tries < 1000 && (uint32_t)ret == RETRY);
	printf("unmapped %s: returned %d after %d tries\n", what, (int)ret, tries);
	return (int)ret != -1;
}

static int unmapped(void)
{
	char *gone = map(HC_PAGE), *out = map(HC_OUTPUT_SIZE);
	void *array[] = {"hcmem", gone, out};
	void *no_output[] = {"hcmem", "unmapped", gone};
	int bad = 0;

	munmap(gone, HC_PAGE);
	hc_touch((void *[]){"hcmem", out}, 2);
	bad |= call_until_answered("array", (void **)gone, 3);
	bad |= call_until_answered("argument", array, 3);
	bad |= call_until_answered("output", no_output, 3);
	return bad;
}

int main(int argc, char **argv)
{
	if (argc == 3 && !strcmp(argv[1], "evicted"))
		return evicted(atoi(argv[2]));
	if (argc == 2 && !strcmp(argv[1], "unmapped"))
		return unmapped();
	fprintf(stderr, "Usage: %s evicted N | unmapped\n", argv[0]);
	return 2;
}
