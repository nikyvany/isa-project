#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>  // For fcntl, O_NONBLOCK
#include <unistd.h>

#include "tcp.h"

#define TCP_READ_CHUNK 16384 // bytes read by one recv() call

time_t monotonic_seconds(void) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return now.tv_sec;
}

void tcp_init(Tcp_connection_set *set) {
    set->count = 0;
}

static int set_nonblocking(int fd) { // returns 0 on success, -1 on failure
    int flags = fcntl(fd, F_GETFL);
    if (flags == -1 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) == -1) {
        return -1;
    }
    if (fcntl(fd, F_SETFD, FD_CLOEXEC) == -1) {
        return -1;
    }
    return 0;
}

void tcp_accept(Tcp_connection_set *set, int listen_fd) {
    struct sockaddr_storage address;
    socklen_t address_length = sizeof(address);

    int fd = accept(listen_fd, (struct sockaddr *)&address, &address_length);
    if (fd < 0) {
        // EAGAIN / ECONNABORTED: the client disconnected meanwhile.
        // EMFILE / ENFILE: no free descriptor, the connection waits in the backlog
        if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR && errno != ECONNABORTED
            && errno != EMFILE && errno != ENFILE) {
            perror("accept");
        }
        return;
    }

    if (set->count >= MAX_TCP_CONNECTIONS) {
        close(fd); // limit reached: the client sees the connection closed and may retry
        return;
    }
    // On Linux an accepted socket does not inherit O_NONBLOCK from the listener
    if (set_nonblocking(fd) != 0) {
        perror("fcntl");
        close(fd);
        return;
    }

    Tcp_connection *connection = calloc(1, sizeof(*connection));
    if (connection == NULL) {
        close(fd);
        return;
    }
    connection->fd = fd;
    connection->listen_fd = listen_fd;
    connection->address = address;
    connection->address_length = address_length;
    connection->last_activity = monotonic_seconds();

    set->items[set->count] = connection;
    set->count++;
}

static void reset_message(Tcp_connection *connection) {
    free(connection->message);
    connection->message = NULL;
    connection->message_length = 0;
    connection->message_received = 0;
    connection->prefix_received = 0;
}

static void deliver_message(Tcp_connection *connection, Message_handler handler, void *context) {
    Client client;

    memset(&client, 0, sizeof(client));
    client.socktype = SOCK_STREAM;
    client.listen_fd = connection->listen_fd;
    client.address = connection->address;
    client.address_length = connection->address_length;
    client.connection = connection;

    if (handler(connection->message, connection->message_length, &client, context) == MESSAGE_DROPPED) {
        connection->closing = 1; // a dropped TCP message closes the connection
    }
    reset_message(connection);
}

// Splits received bytes into messages: 2 bytes of length, then the message itself.
// A message may arrive in several pieces and one piece may contain several messages
static void process_bytes(Tcp_connection *connection, const uint8_t *data, size_t length,
                          Message_handler handler, void *context) {
    size_t used = 0;

    while (used < length && !connection->closing) {
        if (connection->prefix_received < 2) {
            connection->length_prefix[connection->prefix_received] = data[used];
            connection->prefix_received++;
            used++;
            if (connection->prefix_received < 2) {
                continue;
            }

            // Big-endian conversion taken from the internet
            connection->message_length = ((size_t)connection->length_prefix[0] << 8) | connection->length_prefix[1];
            if (connection->message_length == 0) {
                deliver_message(connection, handler, context); // empty message, dropped by the handler
                continue;
            }
            connection->message = malloc(connection->message_length);
            if (connection->message == NULL) {
                connection->closing = 1;
                return;
            }
            continue;
        }

        size_t missing = connection->message_length - connection->message_received;
        size_t available = length - used;
        size_t copy_length = missing;
        if (available < missing) {
            copy_length = available;
        }
        memcpy(connection->message + connection->message_received, data + used, copy_length);
        connection->message_received += copy_length;
        used += copy_length;

        if (connection->message_received == connection->message_length) {
            deliver_message(connection, handler, context);
        }
    }
}

void tcp_read(Tcp_connection *connection, Message_handler handler, void *context) {
    uint8_t chunk[TCP_READ_CHUNK];

    ssize_t received_length = recv(connection->fd, chunk, sizeof(chunk), 0);
    if (received_length < 0) {
        if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
            connection->closing = 1; // e.g. ECONNRESET
        }
        return;
    }
    if (received_length == 0) {
        // The client closed its side. A partly received message is thrown away without
        // a log line; queries already forwarded are still answered before closing
        connection->read_closed = 1;
        reset_message(connection);
        return;
    }

    connection->last_activity = monotonic_seconds();
    process_bytes(connection, chunk, (size_t)received_length, handler, context);
}

void tcp_write(Tcp_connection *connection) {
    while (connection->output_sent < connection->output_length) {
        ssize_t sent_length = send(
            connection->fd,
            connection->output + connection->output_sent,
            connection->output_length - connection->output_sent,
            0
        );
        if (sent_length < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno != EAGAIN && errno != EWOULDBLOCK) {
                connection->closing = 1; // EPIPE, ECONNRESET: the client is gone
            }
            return; // the rest is sent when the socket becomes writable
        }
        connection->output_sent += (size_t)sent_length;
        connection->last_activity = monotonic_seconds();
    }

    // Everything sent: release the buffer
    free(connection->output);
    connection->output = NULL;
    connection->output_length = 0;
    connection->output_sent = 0;
}

void tcp_send_response(Tcp_connection *connection, const uint8_t *response, size_t response_length) {
    if (connection->closing) {
        return;
    }

    // Move the unsent part to the beginning of the buffer
    if (connection->output_sent > 0) {
        memmove(connection->output, connection->output + connection->output_sent,
                connection->output_length - connection->output_sent);
        connection->output_length -= connection->output_sent;
        connection->output_sent = 0;
    }

    uint8_t *new_output = realloc(connection->output, connection->output_length + 2 + response_length);
    if (new_output == NULL) {
        connection->closing = 1;
        return;
    }
    connection->output = new_output;
    // Big-endian conversion taken from the internet
    connection->output[connection->output_length] = (uint8_t)(response_length >> 8);
    connection->output[connection->output_length + 1] = (uint8_t)(response_length & 0xFF);
    memcpy(connection->output + connection->output_length + 2, response, response_length);
    connection->output_length += 2 + response_length;

    tcp_write(connection);
}

int tcp_wants_read(const Tcp_connection *connection) {
    if (connection->read_closed || connection->closing) {
        return 0;
    }
    return 1;
}

int tcp_wants_write(const Tcp_connection *connection) {
    if (connection->closing) {
        return 0;
    }
    if (connection->output_sent < connection->output_length) {
        return 1;
    }
    return 0;
}

int tcp_should_close(const Tcp_connection *connection, time_t now) {
    int output_waiting = tcp_wants_write(connection);

    if (connection->closing) {
        return 1;
    }
    if (connection->read_closed && connection->pending_queries == 0 && !output_waiting) {
        return 1; // the client closed it and everything is answered
    }
    if (now - connection->last_activity >= TCP_IDLE_TIMEOUT_S) {
        // A connection waiting for the upstream is not idle (the upstream timeout ends the wait),
        // but a client that does not read its responses is
        if (connection->pending_queries == 0 || output_waiting) {
            return 1;
        }
    }
    return 0;
}

void tcp_close(Tcp_connection_set *set, int index) {
    Tcp_connection *connection = set->items[index];

    close(connection->fd);
    free(connection->message);
    free(connection->output);
    free(connection);

    set->count--;
    set->items[index] = set->items[set->count];
    set->items[set->count] = NULL;
}

void tcp_close_all(Tcp_connection_set *set) {
    while (set->count > 0) {
        tcp_close(set, set->count - 1);
    }
}
