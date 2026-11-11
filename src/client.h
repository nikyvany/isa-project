#ifndef CLIENT_H
#define CLIENT_H

#include <sys/types.h>
#include <sys/socket.h>

struct Tcp_connection; // tcp.h

// Where a response has to be sent: kept with every query until it is answered
typedef struct {
    int socktype;                     // SOCK_DGRAM (UDP) or SOCK_STREAM (TCP)
    int listen_fd;                    // socket that received the query (UDP: the response must leave from it)
    struct sockaddr_storage address;  // client address and port
    socklen_t address_length;
    struct Tcp_connection *connection; // TCP: connection of the query, NULL for UDP or when it was closed
} Client;

#endif
