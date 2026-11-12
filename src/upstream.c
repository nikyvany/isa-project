#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <curl/curl.h>

#include "upstream.h"
#include "dns.h"
#include "exit_codes.h"

static void check_curl_features(void) {
    const curl_version_info_data *info = curl_version_info(CURLVERSION_NOW);

    // Without an asynchronous resolver libcurl resolves the upstream hostname by a blocking
    // getaddrinfo() call, which would stop the whole single-threaded event loop
    if ((info->features & CURL_VERSION_ASYNCHDNS) == 0) {
        fprintf(stderr, "Warning: libcurl %s has no asynchronous DNS resolver, resolving the upstream may block\n",
                info->version);
    }
}

static int set_multi_option(CURLM *multi, CURLMoption option, long value) { // returns 0 on success
    if (curl_multi_setopt(multi, option, value) != CURLM_OK) {
        fprintf(stderr, "Error: cannot configure libcurl multi handle (option %d)\n", (int)option);
        return -1;
    }
    return 0;
}

int upstream_init(Upstream *upstream, const Params_struct *params) {
    memset(upstream, 0, sizeof(*upstream));
    upstream->url = params->doh_url;
    upstream->timeout_ms = (long)params->timeout_s * 1000;
    upstream->insecure = params->insecure;
    upstream->ca_file = getenv("SSL_CERT_FILE"); // NULL: libcurl's default trust store

    if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) {
        fprintf(stderr, "Error: cannot initialize libcurl\n");
        return EX_OSERR;
    }
    check_curl_features();

    upstream->multi = curl_multi_init();
    if (upstream->multi == NULL) {
        fprintf(stderr, "Error: cannot create libcurl multi handle\n");
        curl_global_cleanup();
        return EX_OSERR;
    }

    // HTTP/1.1 has no multiplexing: each parallel request needs its own connection, so libcurl
    // must be allowed to open as many connections as there can be outstanding requests,
    // otherwise it would queue requests and a slow upstream would delay the others
    // with HTTP/2 the requests are multiplexed over fewer connections
    if (set_multi_option(upstream->multi, CURLMOPT_MAX_HOST_CONNECTIONS, MAX_OUTSTANDING_REQUESTS) != 0
        || set_multi_option(upstream->multi, CURLMOPT_MAX_TOTAL_CONNECTIONS, MAX_OUTSTANDING_REQUESTS) != 0
        || set_multi_option(upstream->multi, CURLMOPT_MAXCONNECTS, MAX_OUTSTANDING_REQUESTS) != 0
        || set_multi_option(upstream->multi, CURLMOPT_PIPELINING, CURLPIPE_MULTIPLEX) != 0) {
        upstream_cleanup(upstream);
        return EX_OSERR;
    }

    // RFC 8484 the DNS message is the POST body with media type application/dns-message.
    // "Expect:" disables "Expect: 100-continue", which would add a round trip for larger bodies.
    const char *header_lines[] = {
        "Content-Type: application/dns-message",
        "Accept: application/dns-message",
        "Expect:",
    };
    for (size_t i = 0; i < sizeof(header_lines) / sizeof(header_lines[0]); ++i) {
        struct curl_slist *new_list = curl_slist_append(upstream->headers, header_lines[i]);
        if (new_list == NULL) {
            fprintf(stderr, "Error: out of memory\n");
            upstream_cleanup(upstream);
            return EX_OSERR;
        }
        upstream->headers = new_list;
    }

    fprintf(stderr, "max outstanding upstream requests: %d\n", MAX_OUTSTANDING_REQUESTS);
    return 0;
}

// libcurl write callback: appends a piece of the HTTP response body
static size_t collect_response(char *data, size_t size, size_t count, void *user_data) {
    Pending_query *query = user_data;
    size_t piece_length = size * count;

    if (query->response_length + piece_length > DNS_MAX_MESSAGE_SIZE) {
        query->response_too_large = 1;
        return 0; // returning less than piece_length aborts the transfer
    }
    uint8_t *new_buffer = realloc(query->response, query->response_length + piece_length);
    if (new_buffer == NULL) {
        return 0;
    }
    memcpy(new_buffer + query->response_length, data, piece_length);
    query->response = new_buffer;
    query->response_length += piece_length;
    return piece_length;
}

static int configure_request(const Upstream *upstream, Pending_query *query) { // returns 0 on success
    CURL *easy = query->easy;
    int failed = 0;

    failed |= curl_easy_setopt(easy, CURLOPT_URL, upstream->url) != CURLE_OK;
    failed |= curl_easy_setopt(easy, CURLOPT_PROTOCOLS_STR, "http,https") != CURLE_OK;
    // POSTFIELDS makes it a POST; the body is not copied, it lives in query->request
    failed |= curl_easy_setopt(easy, CURLOPT_POSTFIELDS, query->request) != CURLE_OK;
    failed |= curl_easy_setopt(easy, CURLOPT_POSTFIELDSIZE, (long)query->request_length) != CURLE_OK;
    failed |= curl_easy_setopt(easy, CURLOPT_HTTPHEADER, upstream->headers) != CURLE_OK;
    failed |= curl_easy_setopt(easy, CURLOPT_FOLLOWLOCATION, 0L) != CURLE_OK; // redirects MUST NOT be followed
    failed |= curl_easy_setopt(easy, CURLOPT_TIMEOUT_MS, upstream->timeout_ms) != CURLE_OK;
    failed |= curl_easy_setopt(easy, CURLOPT_NOSIGNAL, 1L) != CURLE_OK; // no SIGALRM, signals belong to us
    failed |= curl_easy_setopt(easy, CURLOPT_WRITEFUNCTION, collect_response) != CURLE_OK;
    failed |= curl_easy_setopt(easy, CURLOPT_WRITEDATA, query) != CURLE_OK;
    failed |= curl_easy_setopt(easy, CURLOPT_PRIVATE, query) != CURLE_OK; // finished handle -> query

    if (upstream->insecure) {
        failed |= curl_easy_setopt(easy, CURLOPT_SSL_VERIFYPEER, 0L) != CURLE_OK;
        failed |= curl_easy_setopt(easy, CURLOPT_SSL_VERIFYHOST, 0L) != CURLE_OK;
    } else if (upstream->ca_file != NULL) {
        failed |= curl_easy_setopt(easy, CURLOPT_CAINFO, upstream->ca_file) != CURLE_OK;
    }

    if (failed) {
        return -1;
    }
    return 0;
}

static void free_query(Pending_query *query) {
    if (query->easy != NULL) {
        curl_easy_cleanup(query->easy);
    }
    free(query->request);
    free(query->response);
    free(query);
}

static void link_query(Upstream *upstream, Pending_query *query) {
    query->previous = NULL;
    query->next = upstream->first;
    if (upstream->first != NULL) {
        upstream->first->previous = query;
    }
    upstream->first = query;
}

static void unlink_query(Upstream *upstream, Pending_query *query) {
    if (query->previous != NULL) {
        query->previous->next = query->next;
    } else {
        upstream->first = query->next;
    }
    if (query->next != NULL) {
        query->next->previous = query->previous;
    }
}

int upstream_forward(Upstream *upstream, const uint8_t *query_message, size_t length, const Dns_query *parsed,
                     const Client *client) {
    if (upstream->outstanding >= MAX_OUTSTANDING_REQUESTS) {
        return UPSTREAM_REJECTED;
    }

    Pending_query *query = calloc(1, sizeof(*query));
    if (query == NULL) {
        return UPSTREAM_REJECTED;
    }
    query->client = *client;
    query->query = *parsed;
    query->request = malloc(length);
    if (query->request == NULL) {
        free_query(query);
        return UPSTREAM_REJECTED;
    }
    memcpy(query->request, query_message, length);
    query->request_length = length;
    dns_set_id(query->request, 0); // RFC 8484: ID 0 makes responses cache-friendly

    query->easy = curl_easy_init();
    if (query->easy == NULL || configure_request(upstream, query) != 0) {
        fprintf(stderr, "Warning: cannot create upstream request\n");
        free_query(query);
        return UPSTREAM_REJECTED;
    }
    if (curl_multi_add_handle(upstream->multi, query->easy) != CURLM_OK) {
        fprintf(stderr, "Warning: cannot start upstream request\n");
        free_query(query);
        return UPSTREAM_REJECTED;
    }

    link_query(upstream, query);
    upstream->outstanding++;
    return UPSTREAM_STARTED;
}

// Returns NULL if the upstream answer can be relayed, otherwise a reason for SERVFAIL
static const char *check_response(const Pending_query *query, CURLcode result) {
    static char reason[128]; // single-threaded, the text is used before the next call
    long status = 0;

    if (result != CURLE_OK) {
        if (query->response_too_large) {
            return "response body larger than 65535 octets";
        }
        return curl_easy_strerror(result); // resolution, connection, TLS, timeout, ...
    }
    curl_easy_getinfo(query->easy, CURLINFO_RESPONSE_CODE, &status);
    if (status < 200 || status > 299) {
        snprintf(reason, sizeof(reason), "HTTP status %ld", status); // includes redirects (3xx)
        return reason;
    }
    if (query->response_length < DNS_HEADER_SIZE) {
        return "response shorter than a DNS header";
    }
    if (!dns_is_response(query->response)) {
        return "response has QR = 0";
    }
    if (dns_get_opcode(query->response) != DNS_OPCODE_QUERY) {
        return "response OPCODE is not QUERY";
    }
    if (dns_get_qdcount(query->response) != 1) {
        return "response QDCOUNT is not 1";
    }
    if (!dns_same_question(query->request, query->request_length, query->response, query->response_length)) {
        return "response question differs from the query";
    }
    return NULL;
}

// Removes the request from libcurl, reports the result through on_done and frees it
static void finish_query(Upstream *upstream, Pending_query *query, CURLcode result, int aborted) {
    curl_multi_remove_handle(upstream->multi, query->easy);

    if (aborted) {
        upstream->on_done(query, NULL, 0);
    } else {
        const char *failure = check_response(query, result);
        if (failure == NULL) {
            dns_set_id(query->response, query->query.id); // the only change besides UDP truncation
            upstream->on_done(query, query->response, query->response_length);
        } else {
            fprintf(stderr, "Warning: upstream request failed: %s\n", failure);
            upstream->on_done(query, NULL, 0);
        }
    }

    unlink_query(upstream, query);
    upstream->outstanding--;
    free_query(query);
}

void upstream_perform(Upstream *upstream) {
    int running_transfers = 0;
    int messages_left = 0;
    CURLMsg *message;

    if (curl_multi_perform(upstream->multi, &running_transfers) != CURLM_OK) {
        fprintf(stderr, "Warning: curl_multi_perform failed\n");
    }

    while ((message = curl_multi_info_read(upstream->multi, &messages_left)) != NULL) {
        if (message->msg != CURLMSG_DONE) {
            continue;
        }
        char *private_data = NULL;
        CURLcode result = message->data.result; // read before the handle is removed
        curl_easy_getinfo(message->easy_handle, CURLINFO_PRIVATE, &private_data);
        finish_query(upstream, (Pending_query *)private_data, result, 0);
    }
}

void upstream_abort_all(Upstream *upstream) {
    while (upstream->first != NULL) {
        finish_query(upstream, upstream->first, CURLE_OK, 1);
    }
}

void upstream_forget_connection(Upstream *upstream, const struct Tcp_connection *connection) {
    for (Pending_query *query = upstream->first; query != NULL; query = query->next) {
        if (query->client.connection == connection) {
            query->client.connection = NULL;
        }
    }
}

void upstream_cleanup(Upstream *upstream) {
    // Requests still in progress are dropped without an answer (normally aborted before)
    while (upstream->first != NULL) {
        Pending_query *query = upstream->first;
        curl_multi_remove_handle(upstream->multi, query->easy);
        unlink_query(upstream, query);
        free_query(query);
    }
    upstream->outstanding = 0;

    if (upstream->headers != NULL) {
        curl_slist_free_all(upstream->headers);
        upstream->headers = NULL;
    }
    if (upstream->multi != NULL) {
        curl_multi_cleanup(upstream->multi);
        upstream->multi = NULL;
        curl_global_cleanup();
    }
}
