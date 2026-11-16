#include <stdio.h>
#include <signal.h> // For signal handling

#include "cli.h"
#include "net.h"
#include "server.h"
#include "signals.h"
#include "upstream.h"
#include "blocklist.h"
#include "zone.h"
#include "process.h"
#include "exit_codes.h"

int main(int argc, char *argv[]) {
    Params_struct params;
    Listener_set listeners;
    Upstream upstream;
    Zone_set zones;
    Blocklist blocklist;
    Local_data local;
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

    // All zone files and blocklists are parsed before serving; any error ends the start-up (EX_CONFIG)
    zone_set_init(&zones);
    blocklist_init(&blocklist);
    for (int i = 0; i < params.zonefile_count && result == 0; ++i) {
        result = zone_load(&zones, params.zonefile[i]);
    }
    for (int i = 0; i < params.blocklist_count && result == 0; ++i) {
        result = blocklist_load(&blocklist, params.blocklist[i]);
    }
    if (result != 0) {
        zone_set_free(&zones);
        blocklist_free(&blocklist);
        free_params(&params);
        return result;
    }
    local.zones = &zones;
    local.blocklist = &blocklist;

    raise_fd_limit();

    result = upstream_init(&upstream, &params);
    if (result != 0) {
        zone_set_free(&zones);
        blocklist_free(&blocklist);
        free_params(&params);
        return result;
    }

    result = open_listeners(params.address, params.port, &listeners);
    if (result != 0) {
        upstream_cleanup(&upstream);
        zone_set_free(&zones);
        blocklist_free(&blocklist);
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
        zone_set_free(&zones);
        blocklist_free(&blocklist);
        free_params(&params);
        return EX_OSERR;
    }
    print_listeners(&listeners);

    result = run_server(&listeners, &upstream, &local);

    signals_cleanup();
    close_listeners(&listeners);
    upstream_cleanup(&upstream);
    zone_set_free(&zones);
    blocklist_free(&blocklist);
    free_params(&params);
    return result;
}
