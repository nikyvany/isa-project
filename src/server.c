#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <signal.h> // For signal handling
#include <poll.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/socket.h>

#include "server.h"
#include "exit_codes.h"

#define POLL_INTERVAL_MS 500 // upper bound for noticing a signal that arrived just before poll()
#define UDP_BUFFER_SIZE 65535

static volatile sig_atomic_t stop_requested = 0;

static void handle_stop_signal(int signal_number) {
    (void)signal_number;
    stop_requested = 1;
}

static int install_signal_handlers(void) { // returns 0 on success, -1 on failure
    struct sigaction action;

    memset(&action, 0, sizeof(action));
    action.sa_handler = handle_stop_signal;
    sigemptyset(&action.sa_mask);
    action.sa_flags = 0; // no SA_RESTART, so poll() is interrupted with EINTR

    if (sigaction(SIGINT, &action, NULL) != 0 || sigaction(SIGTERM, &action, NULL) != 0) {
        return -1;
    }
    return 0;
}

static void handle_udp_message(int sockfd) {
    char buffer[UDP_BUFFER_SIZE];
    struct sockaddr_storage client_address;
    socklen_t client_address_length = sizeof(client_address);

    ssize_t received_length = recvfrom(
        sockfd,
        buffer,
        sizeof(buffer),
        0,
        (struct sockaddr *)&client_address,
        &client_address_length
    );

    if (received_length < 0) {
        if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK) {
            perror("recvfrom");
        }
        return;
    }

    // TODO: process the DNS message (validation, zones, blocklist, forwarding, query log)
    // For now the message is echoed back from the socket that received it.
    ssize_t sent_length = sendto(
        sockfd,
        buffer,
        received_length,
        0,
        (struct sockaddr *)&client_address,
        client_address_length
    );

    if (sent_length < 0) {
        perror("sendto");
    }
}

static void handle_tcp_connection(int listen_fd) {
    int client_fd = accept(listen_fd, NULL, NULL);
    if (client_fd < 0) {
        return; // the client may have disconnected meanwhile, that is not fatal
    }
    // TODO: read length-prefixed DNS messages, idle timeout 10 s, several queries per connection
    close(client_fd);
}

int run_server(Listener_set *set) {
    struct pollfd fds[MAX_LISTENERS];

    if (install_signal_handlers() != 0) {
        perror("sigaction");
        return EX_OSERR;
    }

    for (int i = 0; i < set->count; ++i) {
        fds[i].fd = set->items[i].fd;
        fds[i].events = POLLIN;
        fds[i].revents = 0;
    }

    while (!stop_requested) {
        int ready = poll(fds, set->count, POLL_INTERVAL_MS);
        if (ready < 0) {
            if (errno == EINTR) {
                continue; // signal arrived, loop condition decides
            }
            perror("poll");
            return EX_OSERR;
        }

        for (int i = 0; i < set->count && ready > 0; ++i) {
            if ((fds[i].revents & POLLIN) == 0) {
                continue;
            }
            ready--;
            if (set->items[i].socktype == SOCK_DGRAM) {
                handle_udp_message(fds[i].fd);
            } else {
                handle_tcp_connection(fds[i].fd);
            }
        }
    }

    // TODO: answer in-flight queries SERVFAIL and log them before exiting
    return 0;
}
