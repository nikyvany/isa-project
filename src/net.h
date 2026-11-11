#ifndef NET_H
#define NET_H

#define MAX_LISTENERS 4 // UDP + TCP for IPv4 and IPv6

typedef struct {
    int fd;
    int family;   // AF_INET or AF_INET6
    int socktype; // SOCK_DGRAM or SOCK_STREAM
} Listener;

typedef struct {
    Listener items[MAX_LISTENERS];
    int count;
} Listener_set;

// Binds UDP and TCP sockets. Without address: IPv4 0.0.0.0 and IPv6 :: (4 sockets),
// with address: only its family (2 sockets). Returns 0 or EX_UNAVAILABLE (nothing stays open on failure)
int open_listeners(const char *address, int port, Listener_set *set);

// Prints "listening on <address>:<port>" for every socket on stderr
void print_listeners(const Listener_set *set);

void close_listeners(Listener_set *set);

#endif
