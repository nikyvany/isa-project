#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/socket.h>

#include "server.h"
#include "signals.h"
#include "dns.h"
#include "client.h"
#include "tcp.h"
#include "process.h"
#include "log.h"
#include "exit_codes.h"

#define LOOP_TIMEOUT_MS 1000 // maximum sleep of the event loop when nothing happens
#define UDP_BUFFER_SIZE 65535
// Descriptors watched by curl_multi_poll() besides libcurl's own: listeners, signal pipe, TCP clients
#define MAX_WATCHED_FDS (MAX_LISTENERS + 1 + MAX_TCP_CONNECTIONS)

// Sends a response to a UDP client from the socket that received the query
static void send_udp_response(const Client *client, const uint8_t *response, size_t response_length) {
    ssize_t sent_length = sendto(
        client->listen_fd,
        response,
        response_length,
        0,
        (const struct sockaddr *)&client->address,
        client->address_length
    );

    if (sent_length < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
        perror("sendto"); // a lost UDP response is not fatal, the client retries
    }
}

// Sends a response to the client: UDP responses over the limit are truncated, TCP ones never.
// query is the parsed client's query (decides the UDP limit)
static void send_response(const Client *client, const Dns_query *query, const uint8_t *response, size_t response_length) {
    if (client->socktype == SOCK_DGRAM) {
        size_t limit = dns_udp_limit(query);
        if (response_length <= limit) {
            send_udp_response(client, response, response_length);
            return;
        }
        Dns_response truncated; // a copy: the original may be the upstream's buffer
        memcpy(truncated.data, response, response_length);
        truncated.length = dns_truncate(truncated.data, response_length, limit, query);
        send_udp_response(client, truncated.data, truncated.length);
    } else if (client->connection != NULL) {
        // NULL: the connection is already closed
        tcp_send_response(client->connection, response, response_length);
    }
}

// Called by the upstream module when a forwarded query is finished
static void forward_finished(const Pending_query *query, const uint8_t *response, size_t response_length) {
    Dns_response servfail;

    if (query->client.connection != NULL) {
        query->client.connection->pending_queries--;
    }
    if (response == NULL) {
        // failure or shutdown: SERVFAIL with the question and OPT of the forwarded query
        response_length = process_build_servfail(query->request, &query->query, &servfail);
        response = servfail.data;
    }
    send_response(&query->client, &query->query, response, response_length);
    // the RCODE that was sent (truncation keeps it); also when the TCP client has already left
    log_message(&query->client, &query->query, VERDICT_FORWARDED, dns_get_rcode(response));
}

// What handle_message() needs besides the message
typedef struct {
    Upstream *upstream;
    const Local_data *local;
} Server_context;

// Common processing of one UDP datagram or TCP message. Returns MESSAGE_ACCEPTED or MESSAGE_DROPPED
static int handle_message(const uint8_t *message, size_t length, const Client *client, void *context) {
    Server_context *server = context;
    Upstream *upstream = server->upstream;
    Process_result result;

    process_message(message, length, server->local, &result);

    if (result.verdict == VERDICT_DROPPED) {
        log_message(client, &result.query, VERDICT_DROPPED, LOG_NO_RCODE);
        return MESSAGE_DROPPED;
    }
    if (result.verdict != VERDICT_FORWARDED) {
        // invalid, blocked (later also local): the response is built by the proxy
        send_response(client, &result.query, result.response.data, result.response.length);
        log_message(client, &result.query, result.verdict, dns_get_rcode(result.response.data));
        return MESSAGE_ACCEPTED;
    }

    if (upstream_forward(upstream, message, length, &result.query, client) == UPSTREAM_STARTED) {
        if (client->connection != NULL) {
            client->connection->pending_queries++;
        }
        return MESSAGE_ACCEPTED;
    }

    // cap reached or the request could not be created: SERVFAIL at once
    size_t servfail_length = process_build_servfail(message, &result.query, &result.response);
    send_response(client, &result.query, result.response.data, servfail_length);
    log_message(client, &result.query, VERDICT_FORWARDED, DNS_RCODE_SERVFAIL);
    return MESSAGE_ACCEPTED;
}

static void handle_udp_message(const Listener *listener, Server_context *server) {
    uint8_t buffer[UDP_BUFFER_SIZE];
    Client client;

    memset(&client, 0, sizeof(client));
    client.socktype = SOCK_DGRAM;
    client.listen_fd = listener->fd;
    client.address_length = sizeof(client.address);

    ssize_t received_length = recvfrom(
        listener->fd,
        buffer,
        sizeof(buffer),
        0,
        (struct sockaddr *)&client.address,
        &client.address_length
    );

    if (received_length < 0) {
        if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK) {
            perror("recvfrom");
        }
        return;
    }
    handle_message(buffer, (size_t)received_length, &client, server);
}

static void add_watched_fd(struct curl_waitfd *fds, int *count, int fd, short events) {
    fds[*count].fd = fd;
    fds[*count].events = events;
    fds[*count].revents = 0;
    (*count)++;
}

// Closes TCP connections that are finished, failed or idle
static void close_finished_connections(Tcp_connection_set *connections, Upstream *upstream) {
    time_t now = monotonic_seconds();

    // From the end: tcp_close() moves the last connection to the freed place
    for (int i = connections->count - 1; i >= 0; --i) {
        if (tcp_should_close(connections->items[i], now)) {
            upstream_forget_connection(upstream, connections->items[i]);
            tcp_close(connections, i);
        }
    }
}

int run_server(Listener_set *set, Upstream *upstream, const Local_data *local) {
    // Our own file descriptors watched together with libcurl's sockets by curl_multi_poll():
    // all listeners, the read end of the signal pipe and the TCP connections
    struct curl_waitfd extra_fds[MAX_WATCHED_FDS];
    Tcp_connection_set connections;
    int result = 0;

    Server_context server = {upstream, local};

    upstream->on_done = forward_finished;
    tcp_init(&connections);

    while (!signals_stop_requested()) {
        // The list is built again in every iteration: connections come and go, and libcurl
        // fills revents only when poll() reports some event (after a timeout it keeps old values)
        int extra_count = 0;
        for (int i = 0; i < set->count; ++i) {
            add_watched_fd(extra_fds, &extra_count, set->items[i].fd, CURL_WAIT_POLLIN);
        }
        int signal_index = extra_count;
        add_watched_fd(extra_fds, &extra_count, signals_fd(), CURL_WAIT_POLLIN);

        // Connections accepted later in this iteration are added at the end of the set,
        // they are not in extra_fds yet and are skipped until the next iteration
        int connection_index = extra_count;
        int watched_connections = connections.count;
        for (int i = 0; i < watched_connections; ++i) {
            short events = 0;
            if (tcp_wants_read(connections.items[i])) {
                events |= CURL_WAIT_POLLIN;
            }
            if (tcp_wants_write(connections.items[i])) {
                events |= CURL_WAIT_POLLOUT;
            }
            add_watched_fd(extra_fds, &extra_count, connections.items[i]->fd, events);
        }

        // Sleeps until one of our descriptors or a libcurl socket is ready, or a timeout
        // (libcurl shortens the timeout when it needs to handle its own timers)
        CURLMcode poll_result = curl_multi_poll(upstream->multi, extra_fds, extra_count, LOOP_TIMEOUT_MS, NULL);
        if (poll_result != CURLM_OK) {
            fprintf(stderr, "Error: curl_multi_poll failed: %s\n", curl_multi_strerror(poll_result));
            result = EX_OSERR;
            break;
        }

        if (extra_fds[signal_index].revents & CURL_WAIT_POLLIN) {
            signals_drain();
            if (signals_stop_requested()) {
                break;
            }
        }

        for (int i = 0; i < set->count; ++i) {
            if ((extra_fds[i].revents & CURL_WAIT_POLLIN) == 0) {
                continue;
            }
            if (set->items[i].socktype == SOCK_DGRAM) {
                handle_udp_message(&set->items[i], &server);
            } else {
                tcp_accept(&connections, set->items[i].fd);
            }
        }

        // Connections are only marked for closing here, so items[i] still matches extra_fds
        for (int i = 0; i < watched_connections; ++i) {
            short revents = extra_fds[connection_index + i].revents;
            if (revents & CURL_WAIT_POLLOUT) {
                tcp_write(connections.items[i]);
            }
            if ((revents & CURL_WAIT_POLLIN) && tcp_wants_read(connections.items[i])) {
                tcp_read(connections.items[i], handle_message, &server);
            }
        }

        upstream_perform(upstream);
        close_finished_connections(&connections, upstream);
    }

    // Shutdown: queries still waiting for the upstream are answered SERVFAIL
    // (TCP answers are sent only if the socket accepts them at once), then connections are closed
    upstream_abort_all(upstream);
    tcp_close_all(&connections);
    return result;
}
