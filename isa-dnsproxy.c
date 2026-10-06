#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include <sys/types.h>  // For data types
#include <sys/socket.h> // For socket functions
#include <netdb.h> // For getaddrinfo and related functions
#include <unistd.h> // For close function
#include <errno.h> // For error handling
#include <signal.h> // For signal handling
#include <stdint.h> // For fixed-width integer types



#define EXIT_INVALID_VALUE 101
#define EX_USAGE 64
#define DEFAULT_PORT 53
#define DEFAULT_TIMEOUT_S 3

void print_help(){
    printf("Usage: ./isa-dnsproxy -u DOH_URL [-p PORT] [-a ADDRESS] [-z ZONEFILE]... [-b BLOCKLIST]... [-w TIMEOUT] [--insecure]\n");
    printf("       ./isa-dnsproxy -h | --help\n");
}

char *doh_url = NULL;
//char *address = NULL;
//char *zonefile = NULL;
//int port = 53;
//int timeout_s = 3;
//bool insecure = false;

typedef struct {
    int port;
    char *address;
    //char **zonefile;  //TODO: change to array of strings for multiple zonefiles
    char *zonefile;
    int zonefile_count;
    //char **blocklist; //TODO: change to array of strings for multiple blocklists
    char *blocklist;
    int blocklist_count;
    int timeout_s;
    int insecure;
} Params_struct;

int valid_ipv4(const char *ip) { // If ipv4 is valid return 1, else return 0
    struct in_addr addr;
    if (ip == NULL) {
        return 0;
    }
    if (inet_pton(AF_INET, ip, &addr) == 1) {
        return 1; // valid IPv4 address
    }
    return 0; // invalid IPv4 address
}

int valid_ipv6(const char *ip) { // If ipv6 is valid return 1, else return 0
    struct in6_addr addr;
    if (ip == NULL) {
        return 0;
    }
    if (inet_pton(AF_INET6, ip, &addr) == 1) {
        return 1; // valid IPv6 address
    }
    return 0; // invalid IPv6 address
}
int check_and_convert_int(const char *str, int *converted_int) {    //if int valid return 1, else return 0
    char *endptr;

    if (str == NULL || *str == '\0') {
        return 0; // Not an integer
    }
    *converted_int = strtol(str, &endptr, 10);
    if (*endptr != '\0') {
        return 0; // Not an integer
    }
    return 1; // Return 1 if the entire string was a valid integer
}


int check_and_parse_parameters(int argc, char *argv[], Params_struct *params) {
    
    int u_seen = 0;
    int p_seen = 0;
    int a_seen = 0;
    int w_seen = 0;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_help();
            return 0;
        }
        if (strcmp(argv[i], "-u") == 0) {
            if (u_seen != 0) {
                fprintf(stderr, "Error: -u can only be set once\n");
                return EX_USAGE;
            }
            u_seen = 1;

            if (i + 1 >= argc) {
                fprintf(stderr, "Error: -u requires a value\n");    // TODO: add test for this error message
                return EX_USAGE;
            }
            if (strncmp(argv[i + 1], "https://", 8) != 0 && strncmp(argv[i + 1], "http://", 7) != 0) {
                fprintf(stderr, "Error: -u requires a valid URL (must start with https:// or http://)\n");
                return EXIT_INVALID_VALUE;
            }
            doh_url = argv[++i];
            // TODO: TESTPRINT print url to stdout for testing !delete later
            printf("DOH URL: %s\n", doh_url);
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
            // TODO: edit validation for the port number
            // TODO: port number can be set only once, if set multiple times, return error
            if (check_and_convert_int(argv[++i], &params->port) == 0) {
                fprintf(stderr, "Error: -p requires a numeric value\n");
                return EXIT_INVALID_VALUE;
            }
            if (params->port < 1 || params->port > 65535) {
                fprintf(stderr, "Error: -p requires a valid port number (1-65535)\n");
                return EXIT_INVALID_VALUE;
            }
            // TODO: TESTPRINT print port to stdout for testing !delete later
            printf("Port: %d\n", params->port);
            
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
            
            // TODO: address can be set only once, if set multiple times, return error
            if (valid_ipv4(argv[i + 1])== 1 || valid_ipv6(argv[i + 1]) == 1) {
                params->address = argv[++i];
            } else {
                fprintf(stderr, "Error: -a requires a valid IPv4 or IPv6 address\n");
                return EX_USAGE;
            }
            // TODO: TESTPRINT print address to stdout for testing !delete later
            printf("Address: %s\n", params->address);
            continue;
        }
        if (strcmp(argv[i], "-z") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "Error: -z requires a value\n");
                return EX_USAGE;
            }
            // TODO: add validation for the zonefile
            params->zonefile = argv[++i];
            params->zonefile_count++;
            printf("Zonefile: %s\n", params->zonefile);
            continue;
        }
        if (strcmp(argv[i], "-b") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "Error: -b requires a value\n");
                return EX_USAGE;
            }
            // TODO: add validation for the blocklist
            params->blocklist = argv[++i];
            params->blocklist_count++;
            printf("Blocklist: %s\n", params->blocklist);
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
            // TODO: timeout can be set only once, if set multiple times, return error
            if (check_and_convert_int(argv[++i], &params->timeout_s) == 0) {
                fprintf(stderr, "Error: -w requires a numeric value\n");
                return EX_USAGE;
            }
            if (params->timeout_s < 1 || params->timeout_s > 3600) {
                fprintf(stderr, "Error: -w requires a valid timeout value (1-3600 seconds)\n");
                return EX_USAGE;
            }
            printf("Timeout: %d seconds\n", params->timeout_s);
            continue;
        }
        if (strcmp(argv[i], "-insecure") == 0) {
            // TODO: implementation for the insecure flag
            params->insecure = 1;
            printf("Insecure mode enabled\n");
            
            continue;
        }

        if (u_seen == 0) {
            fprintf(stderr, "Error: -u is required\n");
            return EX_USAGE;
        }
        
        fprintf(stderr, "Error: unknown argument %s\n", argv[i]);
        return EX_USAGE;
    }

    return 0;
}




// TODO: CHECK IF STDERR CODES ARE ACCORDING TO ZADANI
int main(int argc, char *argv[]) {
    Params_struct params = {0};
    params.port = DEFAULT_PORT;
    params.timeout_s = DEFAULT_TIMEOUT_S;
    check_and_parse_parameters(argc, argv, &params);

    return 0;
}