#include <stdio.h>
#include <signal.h> // For signal handling

#include "cli.h"
#include "net.h"
#include "server.h"

int main(int argc, char *argv[]) {
    Params_struct params;
    Listener_set listeners;
    int result;

    // Writing to a socket closed by the client must not kill the proxy
    signal(SIGPIPE, SIG_IGN);

    init_params(&params);
    result = check_and_parse_parameters(argc, argv, &params);
    if (result == HELP_REQUESTED) {
        free_params(&params);
        return 0;
    }
    if (result != 0) {
        free_params(&params);
        return result;
    }

    result = check_input_files(&params);
    if (result != 0) {
        free_params(&params);
        return result;
    }

    result = open_listeners(params.address, params.port, &listeners);
    if (result != 0) {
        free_params(&params);
        return result;
    }
    print_listeners(&listeners);

    result = run_server(&listeners);

    close_listeners(&listeners);
    free_params(&params);
    return result;
}
