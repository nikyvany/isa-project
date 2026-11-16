#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <stdint.h> // For uint16_t
#include <unistd.h> // For close function
#include <fcntl.h> // For fcntl, O_NONBLOCK
#include <limits.h> // For OPEN_MAX (macOS)
#include <sys/resource.h> // For getrlimit, setrlimit
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/types.h>
#include <sys/socket.h>

#include "net.h"
#include "exit_codes.h"

// Fills addr with the given textual address (or the wildcard if NULL) and port
// Returns the length of the address structure
// 0 if the address is invalid for the family
static socklen_t make_address(int family, const char *address, int port, struct sockaddr_storage *addr) {
    const char *address_to_bind = address;

    memset(addr, 0, sizeof(*addr));

    if (family == AF_INET) {
        struct sockaddr_in *addr4 = (struct sockaddr_in *)addr;
        addr4->sin_family = AF_INET;
        addr4->sin_port = htons((uint16_t)port);
        if (address_to_bind == NULL) {
            address_to_bind = "0.0.0.0"; // no -a given: all local IPv4 addresses
        }
        if (inet_pton(AF_INET, address_to_bind, &addr4->sin_addr) != 1) {
            return 0;
        }
        return sizeof(*addr4);
    }

    struct sockaddr_in6 *addr6 = (struct sockaddr_in6 *)addr;
    addr6->sin6_family = AF_INET6;
    addr6->sin6_port = htons((uint16_t)port);
    if (address_to_bind == NULL) {
        address_to_bind = "::"; // no -a given: all local IPv6 addresses
    }
    if (inet_pton(AF_INET6, address_to_bind, &addr6->sin6_addr) != 1) {
        return 0;
    }
    return sizeof(*addr6);
}

static const char *socktype_name(int socktype) { // name of the transport for messages
    if (socktype == SOCK_DGRAM) {
        return "UDP";
    }
    return "TCP";
}

static void print_bind_error(int family, int socktype, const struct sockaddr_storage *addr, int port, int error_number) {
    char address_text[INET6_ADDRSTRLEN];

    if (family == AF_INET) {
        const struct sockaddr_in *addr4 = (const struct sockaddr_in *)addr;
        inet_ntop(AF_INET, &addr4->sin_addr, address_text, sizeof(address_text));
        fprintf(stderr, "Error: cannot bind %s socket to %s:%d: %s\n",
                socktype_name(socktype), address_text, port, strerror(error_number));
    } else {
        const struct sockaddr_in6 *addr6 = (const struct sockaddr_in6 *)addr;
        inet_ntop(AF_INET6, &addr6->sin6_addr, address_text, sizeof(address_text));
        fprintf(stderr, "Error: cannot bind %s socket to [%s]:%d: %s\n",
                socktype_name(socktype), address_text, port, strerror(error_number));
    }
}

static int create_socket(int family, int socktype, const char *address, int port) { // returns fd or -1
    struct sockaddr_storage addr;
    socklen_t addr_len;
    int sockfd;
    int option_on = 1; // checked by setsockopt() for SO_REUSEADDR and IPV6_V6ONLY
    int saved_errno;

    addr_len = make_address(family, address, port, &addr);
    if (addr_len == 0) {
        fprintf(stderr, "Error: invalid address %s\n", address);
        return -1;
    }

    sockfd = socket(family, socktype, 0);
    if (sockfd == -1) {
        fprintf(stderr, "Error: cannot create %s socket: %s\n", socktype_name(socktype), strerror(errno));
        return -1;
    }

    if (family == AF_INET6) {
        // Platform-dependent: the default of IPV6_V6ONLY differs between systems (on Linux it is
        // net.ipv6.bindv6only, usually 0). We always serve IPv4 by a separate socket, so the
        // IPv6 socket must not accept IPv4 traffic, otherwise it would collide with 0.0.0.0
        if (setsockopt(sockfd, IPPROTO_IPV6, IPV6_V6ONLY, &option_on, sizeof(option_on)) != 0) {
            fprintf(stderr, "Error: cannot set IPV6_V6ONLY: %s\n", strerror(errno));
            close(sockfd);
            return -1;
        }
    }

    if (socktype == SOCK_STREAM) {
        // Only for TCP: allows restarting the proxy while old connections are in TIME_WAIT
        // Platform-dependent: on Linux SO_REUSEADDR on UDP would let two processes bind the same
        // port, so a port in use would not be detected; therefore it is not set for UDP
        setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR, &option_on, sizeof(option_on));
    }

    if (bind(sockfd, (struct sockaddr *)&addr, addr_len) != 0) {
        saved_errno = errno; // close() could overwrite errno
        print_bind_error(family, socktype, &addr, port, saved_errno);
        close(sockfd);
        return -1;
    }

    if (socktype == SOCK_STREAM && listen(sockfd, SOMAXCONN) != 0) {
        fprintf(stderr, "Error: cannot listen on TCP socket: %s\n", strerror(errno));
        close(sockfd);
        return -1;
    }

    // The event loop must never block in recvfrom()/accept(): a readiness report may be stale
    // (e.g. a TCP client that disconnected before accept()), so the sockets are non-blocking
    int flags = fcntl(sockfd, F_GETFL);
    if (flags == -1 || fcntl(sockfd, F_SETFL, flags | O_NONBLOCK) == -1) {
        fprintf(stderr, "Error: cannot make socket non-blocking: %s\n", strerror(errno));
        close(sockfd);
        return -1;
    }

    return sockfd;
}

void raise_fd_limit(void) {
    struct rlimit limit;
    rlim_t wanted;

    if (getrlimit(RLIMIT_NOFILE, &limit) != 0) {
        return; // keep the current limit
    }
    wanted = limit.rlim_max;
#ifdef OPEN_MAX
    // Platform-dependent: on macOS the hard limit may be RLIM_INFINITY, but setrlimit() refuses
    // a soft limit above OPEN_MAX (Linux does not define OPEN_MAX)
    if (wanted > OPEN_MAX) {
        wanted = OPEN_MAX;
    }
#endif
    if (limit.rlim_cur < wanted) {
        limit.rlim_cur = wanted;
        if (setrlimit(RLIMIT_NOFILE, &limit) != 0) {
            fprintf(stderr, "Warning: cannot raise the limit of open files: %s\n", strerror(errno));
        }
    }
}

int open_listeners(const char *address, int port, Listener_set *set) {
    int families[2]; // AF_INET and/or AF_INET6
    int family_count = 0;
    const int socktypes[2] = {SOCK_DGRAM, SOCK_STREAM};

    set->count = 0;

    if (address == NULL) { // all local addresses: IPv4 and IPv6
        families[family_count++] = AF_INET;
        families[family_count++] = AF_INET6;
    } else if (strchr(address, ':') != NULL) { // already validated in CLI, ':' means IPv6
        families[family_count++] = AF_INET6;
    } else {
        families[family_count++] = AF_INET;
    }

    for (int f = 0; f < family_count; ++f) {
        for (int t = 0; t < 2; ++t) {
            int sockfd = create_socket(families[f], socktypes[t], address, port);
            if (sockfd == -1) {
                close_listeners(set);
                return EX_UNAVAILABLE;
            }
            set->items[set->count].fd = sockfd;
            set->items[set->count].family = families[f];
            set->items[set->count].socktype = socktypes[t];
            set->count++;
        }
    }

    return 0;
}

void print_listeners(const Listener_set *set) {
    for (int i = 0; i < set->count; ++i) {
        struct sockaddr_storage addr;
        socklen_t addr_len = sizeof(addr);
        char address_text[INET6_ADDRSTRLEN];
        int port;

        if (getsockname(set->items[i].fd, (struct sockaddr *)&addr, &addr_len) != 0) {
            continue;
        }
        if (addr.ss_family == AF_INET) {
            struct sockaddr_in *addr4 = (struct sockaddr_in *)&addr;
            inet_ntop(AF_INET, &addr4->sin_addr, address_text, sizeof(address_text));
            port = ntohs(addr4->sin_port);
            fprintf(stderr, "listening on %s:%d\n", address_text, port);
        } else {
            struct sockaddr_in6 *addr6 = (struct sockaddr_in6 *)&addr;
            inet_ntop(AF_INET6, &addr6->sin6_addr, address_text, sizeof(address_text));
            port = ntohs(addr6->sin6_port);
            fprintf(stderr, "listening on [%s]:%d\n", address_text, port);
        }
    }
}

void close_listeners(Listener_set *set) {
    for (int i = 0; i < set->count; ++i) {
        close(set->items[i].fd);
        set->items[i].fd = -1;
    }
    set->count = 0;
}
