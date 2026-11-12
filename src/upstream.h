#ifndef UPSTREAM_H
#define UPSTREAM_H

#include <stddef.h>
#include <stdint.h>
#include <curl/curl.h>

#include "cli.h"
#include "client.h"
#include "dns.h"

// Maximum number of upstream (DoH) requests in progress at the same time.
// Required at least 64; queries above the cap are answered SERVFAIL.
// 256 fits into the default Linux limit of 1024 file descriptors even with HTTP/1.1
// where every outstanding request needs its own TCP+TLS connection
// 256 is also soft limit for MacOS
#define MAX_OUTSTANDING_REQUESTS 256

#define UPSTREAM_STARTED 0
#define UPSTREAM_REJECTED -1 // cap reached or the request could not be created: answer SERVFAIL

// One query forwarded to the upstream (one HTTP exchange). Responses are matched to queries
// by the HTTP exchange itself, so two clients using the same DNS ID never get mixed up.
typedef struct Pending_query {
    Client client;               // where to send the response
    Dns_query query;             // parsed client's query: its ID is restored in the response,
                                 // question and OPT are used for SERVFAIL
    uint8_t *request;            // query sent upstream with ID 0 (RFC 8484), the POST body
    size_t request_length;
    uint8_t *response;           // body of the HTTP response, grows as data arrives
    size_t response_length;
    int response_too_large;      // body exceeded DNS_MAX_MESSAGE_SIZE, transfer aborted
    CURL *easy;                  // libcurl handle of this HTTP exchange
    struct Pending_query *previous;
    struct Pending_query *next;
} Pending_query;

// Called exactly once for every forwarded query:
// response != NULL: valid upstream message with the client's ID, to be relayed unchanged
// response == NULL: the request failed (or the proxy is shutting down), answer SERVFAIL
typedef void (*Upstream_done_handler)(const Pending_query *query, const uint8_t *response, size_t response_length);

typedef struct {
    CURLM *multi;                  // libcurl multi handle: drives all transfers from the single event loop
    struct curl_slist *headers;    // HTTP headers shared by all requests
    const char *url;               // -u
    long timeout_ms;               // -w, covers resolution, connection, TLS, request and response
    int insecure;                  // --insecure
    const char *ca_file;           // SSL_CERT_FILE or NULL for the default trust store
    int outstanding;               // number of requests currently in progress
    Pending_query *first;          // list of requests in progress (for shutdown)
    Upstream_done_handler on_done; // set by the server before forwarding
} Upstream;

// Initializes libcurl and the multi handle, prints the request cap on stderr.
// Returns 0 on success or an exit code on failure
int upstream_init(Upstream *upstream, const Params_struct *params);

// Starts a POST request with the query (message and its parsed form).
// Returns UPSTREAM_STARTED or UPSTREAM_REJECTED
int upstream_forward(Upstream *upstream, const uint8_t *message, size_t length, const Dns_query *parsed,
                     const Client *client);

// Lets libcurl make progress on all transfers (non-blocking) and finishes completed ones
void upstream_perform(Upstream *upstream);

// Finishes all requests in progress as failed (on_done with NULL), used at shutdown
void upstream_abort_all(Upstream *upstream);

// The TCP connection is being closed: responses to its queries still in progress are thrown away
void upstream_forget_connection(Upstream *upstream, const struct Tcp_connection *connection);

void upstream_cleanup(Upstream *upstream);

#endif
