#ifndef TCP_H
#define TCP_H

#include <stddef.h>
#include <stdint.h>
#include <time.h>
#include <sys/types.h>
#include <sys/socket.h>

#include "client.h"

// Maximum number of TCP clients connected at the same time. Above it a new connection is
// accepted and closed at once. 512 connections + 256 upstream requests + listeners still
// fit into the default limit of 1024 file descriptors
#define MAX_TCP_CONNECTIONS 512

#define TCP_IDLE_TIMEOUT_S 10 // a connection without traffic is closed after this time

// Result of handling one message
#define MESSAGE_ACCEPTED 0 // answered or forwarded
#define MESSAGE_DROPPED 1  // steps 1-2 of message processing: no answer, a TCP connection is closed

// Called for every complete message read from a connection. message may be NULL when length is 0.
// Returns MESSAGE_ACCEPTED or MESSAGE_DROPPED
typedef int (*Message_handler)(const uint8_t *message, size_t length, const Client *client, void *context);

typedef struct Tcp_connection {
    int fd;
    int listen_fd;                    // listener that accepted the connection
    struct sockaddr_storage address;  // client address and port
    socklen_t address_length;

    // Reading: RFC 1035 §4.2.2 every message is preceded by its length (2 bytes, network order)
    uint8_t length_prefix[2];
    size_t prefix_received;           // 0..2 bytes of the prefix already read
    uint8_t *message;                 // message being read, allocated when its length is known
    size_t message_length;
    size_t message_received;

    // Writing: responses waiting until the client is able to receive them
    uint8_t *output;
    size_t output_length;
    size_t output_sent;               // bytes of output already sent

    int pending_queries;              // queries forwarded to the upstream and not answered yet
    int read_closed;                  // the client closed its side, nothing more to read
    int closing;                      // close at the next check (error, dropped message)
    time_t last_activity;             // monotonic time of the last data read or written
} Tcp_connection;

typedef struct {
    Tcp_connection *items[MAX_TCP_CONNECTIONS];
    int count;
} Tcp_connection_set;

// Seconds of a monotonic clock (not affected by changes of the system time)
time_t monotonic_seconds(void);

void tcp_init(Tcp_connection_set *set);

// Accepts one waiting connection on the listening socket
void tcp_accept(Tcp_connection_set *set, int listen_fd);

// Reads available data and calls handler for every complete message
void tcp_read(Tcp_connection *connection, Message_handler handler, void *context);

// Sends as much of the waiting output as the socket accepts without blocking
void tcp_write(Tcp_connection *connection);

// Adds a response with its length prefix to the output and tries to send it
void tcp_send_response(Tcp_connection *connection, const uint8_t *response, size_t response_length);

int tcp_wants_read(const Tcp_connection *connection);
int tcp_wants_write(const Tcp_connection *connection);

// 1 if the connection is to be closed: error, dropped message, closed by the client and
// everything answered, or idle for TCP_IDLE_TIMEOUT_S
int tcp_should_close(const Tcp_connection *connection, time_t now);

// Closes the connection at index and removes it from the set (the last item takes its place)
void tcp_close(Tcp_connection_set *set, int index);

void tcp_close_all(Tcp_connection_set *set);

#endif
