#ifndef SERVER_H
#define SERVER_H

#include "net.h"
#include "upstream.h"

// Main loop: waits for messages on all listeners and for upstream transfers
// until SIGINT / SIGTERM
// Returns 0 after a signal, or an exit code on a fatal error
int run_server(Listener_set *set, Upstream *upstream);

#endif
