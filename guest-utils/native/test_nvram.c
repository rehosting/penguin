#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <dlfcn.h>

#ifndef RTLD_DEFAULT
#define RTLD_DEFAULT ((void *) 0)
#endif

void print_usage(const char *progname) {
    printf("Usage: %s <command> [arguments]\n", progname);
    printf("\n");
    printf("Commands:\n");
    printf("  get <key>           Get value for the specified key\n");
    printf("  set <key> <value>   Set key to the specified value\n");
    printf("  get_int <key>       Get the key's value as an integer\n");
    printf("  set_int <key> <n>   Set key to the specified integer\n");
    printf("  unset <key>         Remove the specified key\n");
    printf("  clear               Remove all keys\n");
    printf("  reuse <key>         Set, get and unset key, all in this process\n");
    printf("  show                Show all NVRAM variables (if supported)\n");
    printf("  help                Show this help message\n");
    printf("\n");
    printf("Examples:\n");
    printf("  %s get wan_ip\n", progname);
    printf("  %s set lan_ip 192.168.1.1\n", progname);
    printf("\n");
}

int cmd_get(int argc, char *argv[]) {
    if (argc < 3) {
        fprintf(stderr, "Error: get command requires a key\n");
        return 1;
    }

    const char *key = argv[2];

    // Use dlsym instead of weak symbols
    char* (*real_nvram_get)(const char*) = dlsym(RTLD_DEFAULT, "nvram_get");
    if (!real_nvram_get) {
        fprintf(stderr, "Error: nvram_get not available: %s\n", dlerror());
        return 1;
    }

    char *value = real_nvram_get(key);
    if (value) {
        printf("%s\n", value);
        return 0;
    } else {
        // No output for missing keys (matches standard nvram behavior)
        return 1;
    }
}

int cmd_set(int argc, char *argv[]) {
    if (argc < 4) {
        fprintf(stderr, "Error: set command requires key and value\n");
        return 1;
    }

    const char *key = argv[2];
    const char *value = argv[3];

    // Use dlsym instead of weak symbols
    int (*real_nvram_set)(const char*, const char*) = dlsym(RTLD_DEFAULT, "nvram_set");
    if (!real_nvram_set) {
        fprintf(stderr, "Error: nvram_set not available: %s\n", dlerror());
        return 1;
    }

    int result = real_nvram_set(key, value);
    if (result) {
        printf("Set %s=%s\n", key, value);
        return 0;
    } else {
        fprintf(stderr, "Error: Failed to set %s\n", key);
        return 1;
    }
}

int cmd_get_int(int argc, char *argv[]) {
    if (argc < 3) {
        fprintf(stderr, "Error: get_int command requires a key\n");
        return 1;
    }

    int (*real_nvram_get_int)(const char*) = dlsym(RTLD_DEFAULT, "nvram_get_int");
    if (!real_nvram_get_int) {
        fprintf(stderr, "Error: nvram_get_int not available: %s\n", dlerror());
        return 1;
    }
    printf("%d\n", real_nvram_get_int(argv[2]));
    return 0;
}

int cmd_set_int(int argc, char *argv[]) {
    if (argc < 4) {
        fprintf(stderr, "Error: set_int command requires key and value\n");
        return 1;
    }

    int (*real_nvram_set_int)(const char*, const int) = dlsym(RTLD_DEFAULT, "nvram_set_int");
    if (!real_nvram_set_int) {
        fprintf(stderr, "Error: nvram_set_int not available: %s\n", dlerror());
        return 1;
    }
    return real_nvram_set_int(argv[2], atoi(argv[3])) ? 0 : 1;
}

int cmd_unset(int argc, char *argv[]) {
    if (argc < 3) {
        fprintf(stderr, "Error: unset command requires a key\n");
        return 1;
    }

    int (*real_nvram_unset)(const char*) = dlsym(RTLD_DEFAULT, "nvram_unset");
    if (!real_nvram_unset) {
        fprintf(stderr, "Error: nvram_unset not available: %s\n", dlerror());
        return 1;
    }
    return real_nvram_unset(argv[2]) ? 0 : 1;
}

int cmd_clear(int argc, char *argv[]) {
    int (*real_nvram_clear)(void) = dlsym(RTLD_DEFAULT, "nvram_clear");
    if (!real_nvram_clear) {
        fprintf(stderr, "Error: nvram_clear not available: %s\n", dlerror());
        return 1;
    }
    return real_nvram_clear() ? 0 : 1;
}

// Several calls that take the NVRAM lock, in one process. If one of them doesn't
// release it, the next one hangs.
int cmd_reuse(int argc, char *argv[]) {
    if (argc < 3) {
        fprintf(stderr, "Error: reuse command requires a key\n");
        return 1;
    }

    const char *key = argv[2];
    char* (*real_nvram_get)(const char*) = dlsym(RTLD_DEFAULT, "nvram_get");
    int (*real_nvram_set)(const char*, const char*) = dlsym(RTLD_DEFAULT, "nvram_set");
    int (*real_nvram_unset)(const char*) = dlsym(RTLD_DEFAULT, "nvram_unset");
    if (!real_nvram_get || !real_nvram_set || !real_nvram_unset) {
        fprintf(stderr, "Error: nvram functions not available\n");
        return 1;
    }

    const char *values[] = {"first", "second"};
    for (int i = 0; i < 2; i++) {
        if (!real_nvram_set(key, values[i])) {
            fprintf(stderr, "Error: Failed to set %s\n", key);
            return 1;
        }
        char *value = real_nvram_get(key);
        if (!value || strcmp(value, values[i]) != 0) {
            fprintf(stderr, "Error: %s is '%s', expected '%s'\n", key, value ? value : "", values[i]);
            return 1;
        }
        free(value);
    }
    return real_nvram_unset(key) ? 0 : 1;
}

int cmd_show(int argc, char *argv[]) {
    printf("Show command not implemented (libnvram doesn't provide enumeration)\n");
    return 0;
}

int main(int argc, char *argv[]) {
    if (argc < 2) {
        print_usage(argv[0]);
        return 1;
    }

    const char *command = argv[1];

    if (strcmp(command, "get") == 0) {
        return cmd_get(argc, argv);
    } else if (strcmp(command, "set") == 0) {
        return cmd_set(argc, argv);
    } else if (strcmp(command, "get_int") == 0) {
        return cmd_get_int(argc, argv);
    } else if (strcmp(command, "set_int") == 0) {
        return cmd_set_int(argc, argv);
    } else if (strcmp(command, "unset") == 0) {
        return cmd_unset(argc, argv);
    } else if (strcmp(command, "clear") == 0) {
        return cmd_clear(argc, argv);
    } else if (strcmp(command, "reuse") == 0) {
        return cmd_reuse(argc, argv);
    } else if (strcmp(command, "show") == 0) {
        return cmd_show(argc, argv);
    } else if (strcmp(command, "help") == 0 || strcmp(command, "--help") == 0 || strcmp(command, "-h") == 0) {
        print_usage(argv[0]);
        return 0;
    } else {
        fprintf(stderr, "Error: Unknown command '%s'\n", command);
        print_usage(argv[0]);
        return 1;
    }
}
