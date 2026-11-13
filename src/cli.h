#ifndef CLI_H
#define CLI_H

#define HELP_REQUESTED -1 // returned by parameter parsing when -h / --help was given
#define DEFAULT_PORT 53
#define DEFAULT_TIMEOUT_S 3

typedef struct {
    char *doh_url;    // upstream URL (pointer into argv)
    int port;
    char *address;    // NULL = all local addresses
    char **zonefile;  // array of zonefile paths (pointers into argv)
    int zonefile_count;
    char **blocklist; // array of blocklist paths (pointers into argv)
    int blocklist_count;
    int timeout_s;
    int insecure;
} Params_struct;

void print_help(void);

void init_params(Params_struct *params);

// Returns 0 on success, HELP_REQUESTED after printing help, or an exit code on error
int check_and_parse_parameters(int argc, char *argv[], Params_struct *params);

// Checks that the path is a readable regular file ("-" is an ordinary name).
// Prints "<file>:0: <message>" and returns EX_CONFIG otherwise, 0 if it is fine
int check_input_file(const char *path);

// Checks that every -z path is a readable regular file. Returns 0 or EX_CONFIG
int check_input_files(const Params_struct *params);

void free_params(Params_struct *params);

#endif
