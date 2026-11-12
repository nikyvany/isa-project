#include <stdio.h>
#include <signal.h> // For signal handling

#include "cli.h"
#include "net.h"
#include "server.h"
#include "signals.h"
#include "upstream.h"
#include "exit_codes.h"

int main(int argc, char *argv[]) {
    Params_struct params;
    Listener_set listeners;
    Upstream upstream;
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

    raise_fd_limit();

    result = upstream_init(&upstream, &params);
    if (result != 0) {
        free_params(&params);
        return result;
    }

    result = open_listeners(params.address, params.port, &listeners);
    if (result != 0) {
        upstream_cleanup(&upstream);
        free_params(&params);
        return result;
    }

    // Until now SIGINT / SIGTERM keep their default action and terminate the process
    // (a signal before the "listening on" lines must end with a non-zero status).
    // The handlers are installed before the lines are printed, so a signal sent right after
    // seeing them is always handled and ends with 0
    if (signals_init() != 0) {
        perror("signals_init");
        close_listeners(&listeners);
        upstream_cleanup(&upstream);
        free_params(&params);
        return EX_OSERR;
    }
    print_listeners(&listeners);

    result = run_server(&listeners, &upstream);

    signals_cleanup();
    close_listeners(&listeners);
    upstream_cleanup(&upstream);
    free_params(&params);
    return result;
}
