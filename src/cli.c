#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h> // For error handling
#include <limits.h> // For INT_MAX
#include <ctype.h> // For isdigit
#include <arpa/inet.h> // For inet_pton
#include <netinet/in.h>
#include <sys/stat.h> // For stat

#include "cli.h"
#include "exit_codes.h"

void print_help(void) {
    printf("Usage: ./isa-dnsproxy -u DOH_URL [-p PORT] [-a ADDRESS] [-z ZONEFILE]... [-b BLOCKLIST]... [-w TIMEOUT] [--insecure]\n");
    printf("       ./isa-dnsproxy -h | --help\n");
}

void init_params(Params_struct *params) {
    memset(params, 0, sizeof(*params));
    params->port = DEFAULT_PORT;
    params->timeout_s = DEFAULT_TIMEOUT_S;
}

static int valid_ipv4(const char *ip) { // If ipv4 is valid return 1, else return 0
    struct in_addr addr;
    if (ip == NULL) {
        return 0;
    }
    if (inet_pton(AF_INET, ip, &addr) == 1) {
        return 1; // valid IPv4 address
    }
    return 0; // invalid IPv4 address
}

static int valid_ipv6(const char *ip) { // If ipv6 is valid return 1, else return 0
    struct in6_addr addr;
    if (ip == NULL) {
        return 0;
    }
    if (inet_pton(AF_INET6, ip, &addr) == 1) {
        return 1; // valid IPv6 address
    }
    return 0; // invalid IPv6 address
}

static int check_and_convert_int(const char *str, int *converted_int) {    //if int valid return 1, else return 0
    char *endptr;
    long value;

    if (str == NULL || !isdigit((unsigned char)str[0])) {
        return 0; // Not an integer (also rejects empty string, leading whitespace and sign)
    }
    errno = 0; // errno is set to 0 - > strtol() will set errno to ERANGE if the value is out of range
    value = strtol(str, &endptr, 10);
    if (*endptr != '\0') {
        return 0; // Not an integer
    }
    if (errno == ERANGE || value > INT_MAX) {
        return 0; // Does not fit into int
    }
    *converted_int = (int)value;
    return 1; // Return 1 if the entire string was a valid integer
}

static int append_file(char ***files, int *count, char *file) { // returns 1 on success, 0 on allocation failure
    char **new_files = realloc(*files, (*count + 1) * sizeof(char *));
    if (new_files == NULL) {
        return 0;
    }
    new_files[*count] = file;
    *files = new_files;
    (*count)++;
    return 1;
}

void free_params(Params_struct *params) {
    free(params->zonefile);
    params->zonefile = NULL;
    params->zonefile_count = 0;
    free(params->blocklist);
    params->blocklist = NULL;
    params->blocklist_count = 0;
}


int check_and_parse_parameters(int argc, char *argv[], Params_struct *params) {

    int u_seen = 0;
    int p_seen = 0;
    int a_seen = 0;
    int w_seen = 0;

    for (int i = 1; i < argc; ++i) { // -h / --help wins over all validation, so check it first
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_help();
            return HELP_REQUESTED;
        }
    }

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "-u") == 0) {
            if (u_seen != 0) {
                fprintf(stderr, "Error: -u can only be set once\n");
                return EX_USAGE;
            }
            u_seen = 1;

            if (i + 1 >= argc) {
                fprintf(stderr, "Error: -u requires a value\n");
                return EX_USAGE;
            }
            const char *host = NULL; // part of the URL after the scheme
            if (strncmp(argv[i + 1], "https://", 8) == 0) {
                host = argv[i + 1] + 8;
            } else if (strncmp(argv[i + 1], "http://", 7) == 0) {
                host = argv[i + 1] + 7;
            }
            if (host == NULL || *host == '\0' || *host == '/') {
                fprintf(stderr, "Error: -u requires a valid URL (must start with https:// or http:// followed by a host)\n");
                return EX_USAGE;
            }
            params->doh_url = argv[++i];
            continue;
        }
        if (strcmp(argv[i], "-p") == 0) {
            if (p_seen != 0) {
                fprintf(stderr, "Error: -p can only be set once\n");
                return EX_USAGE;
            }
            p_seen = 1;

            if (i + 1 >= argc) {
                fprintf(stderr, "Error: -p requires a value\n");
                return EX_USAGE;
            }
            if (check_and_convert_int(argv[++i], &params->port) == 0) {
                fprintf(stderr, "Error: -p requires a numeric value\n");
                return EX_USAGE;
            }
            if (params->port < 1 || params->port > 65535) {
                fprintf(stderr, "Error: -p requires a valid port number (1-65535)\n");
                return EX_USAGE;
            }
            continue;
        }
        if (strcmp(argv[i], "-a") == 0) {
            if (a_seen != 0) {
                fprintf(stderr, "Error: -a can only be set once\n");
                return EX_USAGE;
            }
            a_seen = 1;

            if (i + 1 >= argc) {
                fprintf(stderr, "Error: -a requires a value\n");
                return EX_USAGE;
            }

            // Platform-dependent: inet_pton on macOS/BSD accepts a zone index ("fe80::1%lo0"),
            // on Linux it is considered invalid
            // if % is present, the address is invalid. If not, check if it's a valid IPv4 or IPv6 address
            if (strchr(argv[i + 1], '%') == NULL && (valid_ipv4(argv[i + 1])== 1 || valid_ipv6(argv[i + 1]) == 1)) {
                params->address = argv[++i];
            } else {
                fprintf(stderr, "Error: -a requires a valid IPv4 or IPv6 address\n");
                return EX_USAGE;
            }
            continue;
        }
        if (strcmp(argv[i], "-z") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "Error: -z requires a value\n");
                return EX_USAGE;
            }
            if (append_file(&params->zonefile, &params->zonefile_count, argv[++i]) == 0) {
                fprintf(stderr, "Error: out of memory\n");
                return EX_OSERR;
            }
            continue;
        }
        if (strcmp(argv[i], "-b") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "Error: -b requires a value\n");
                return EX_USAGE;
            }
            if (append_file(&params->blocklist, &params->blocklist_count, argv[++i]) == 0) {
                fprintf(stderr, "Error: out of memory\n");
                return EX_OSERR;
            }
            continue;
        }
        if (strcmp(argv[i], "-w") == 0) {
            if (w_seen != 0) {
                fprintf(stderr, "Error: -w can only be set once\n");
                return EX_USAGE;
            }
            w_seen = 1;

            if (i + 1 >= argc) {
                fprintf(stderr, "Error: -w requires a value\n");
                return EX_USAGE;
            }
            if (check_and_convert_int(argv[++i], &params->timeout_s) == 0) {
                fprintf(stderr, "Error: -w requires a numeric value\n");
                return EX_USAGE;
            }
            if (params->timeout_s < 1 || params->timeout_s > 3600) {
                fprintf(stderr, "Error: -w requires a valid timeout value (1-3600 seconds)\n");
                return EX_USAGE;
            }
            continue;
        }
        if (strcmp(argv[i], "--insecure") == 0) {
            // TODO: implementation for the insecure flag
            params->insecure = 1;
            continue;
        }

        fprintf(stderr, "Error: unknown argument %s\n", argv[i]);
        return EX_USAGE;
    }

    if (u_seen == 0) { // checked after the loop, so a missing -u is detected for any argument list
        fprintf(stderr, "Error: -u is required\n");
        return EX_USAGE;
    }

    return 0;
}


static int check_regular_readable_file(const char *path) { // returns 0 if ok, EX_CONFIG otherwise
    struct stat file_info;
    FILE *file;

    // -z and -b take regular files only, "-" has no special meaning (it is just a file name)
    if (stat(path, &file_info) != 0) {
        fprintf(stderr, "%s:0: cannot open file: %s\n", path, strerror(errno));
        return EX_CONFIG;
    }
    if (!S_ISREG(file_info.st_mode)) {
        fprintf(stderr, "%s:0: not a regular file\n", path);
        return EX_CONFIG;
    }
    file = fopen(path, "r");
    if (file == NULL) {
        fprintf(stderr, "%s:0: cannot open file: %s\n", path, strerror(errno));
        return EX_CONFIG;
    }
    fclose(file);
    return 0;
}

int check_input_files(const Params_struct *params) {
    // TODO: replace by real parsing of zone files and blocklists (they also exit with EX_CONFIG)
    for (int i = 0; i < params->zonefile_count; ++i) {
        if (check_regular_readable_file(params->zonefile[i]) != 0) {
            return EX_CONFIG;
        }
    }
    for (int i = 0; i < params->blocklist_count; ++i) {
        if (check_regular_readable_file(params->blocklist[i]) != 0) {
            return EX_CONFIG;
        }
    }
    return 0;
}
