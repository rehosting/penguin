#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

__attribute__((noinline)) int test_add(int x, int y) {
    return x + y;
}

/* More arguments than any calling convention passes in registers, and a
 * negative result: `test_executable many`. noipa keeps the calls as written. */
__attribute__((noipa)) int test_many(int a, int b, int c, int d, int e,
                                     int f, int g, int h, int i, int j) {
    return -(a + b + c + d + e + f + g + h + i + j);
}

int main(int argc, char *argv[]) {
    if (argc == 2 && !strcmp(argv[1], "many")) {
        printf("test_many: %d\n", test_many(11, 12, 13, 14, 15, 16, 17, 18, 19, 20));
        return 0;
    }
    /* `test_executable exec PROG ARGS...`: PROG gets a pointer array of this
     * program's own word size. */
    if (argc > 2 && !strcmp(argv[1], "exec")) {
        execv(argv[2], argv + 2);
        perror("execv");
        return 1;
    }
    if (argc != 3) {
        printf("Usage: %s <int1> <int2>\n", argv[0]);
        return 1;
    }

    int a = atoi(argv[1]);
    int b = atoi(argv[2]);
    int result = test_add(a, b);
    printf("Result of %d + %d = %d\n", a, b, result);
    return 0;
}
