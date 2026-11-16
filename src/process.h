#ifndef PROCESS_H
#define PROCESS_H

#include <stddef.h>
#include <stdint.h>

#include "dns.h"
#include "blocklist.h"
#include "zone.h"

// Verdict of a message (assignment, table "Verdict")
typedef enum {
    VERDICT_DROPPED,    // steps 1-2: no response
    VERDICT_INVALID,    // steps 3-8: FORMERR, NOTIMP or REFUSED built by the proxy
    VERDICT_LOCAL,      // answered from a loaded zone
    VERDICT_BLOCKED,    // NXDOMAIN, the name matches a blocklist entry
    VERDICT_FORWARDED,  // to be sent to the upstream
} Verdict;

// Data loaded at start-up that decides local answers
typedef struct {
    const Zone_set *zones;
    const Blocklist *blocklist;
} Local_data;

typedef struct {
    Verdict verdict;
    Dns_query query;        // what was read from the message (also for forwarding and the log)
    Dns_response response;  // the response for INVALID, LOCAL and BLOCKED
} Process_result;

// Checks the message in the order required by the assignment and decides its verdict.
// For INVALID / LOCAL / BLOCKED the response is ready in result->response (not truncated yet)
void process_message(const uint8_t *message, size_t length, const Local_data *local, Process_result *result);

// SERVFAIL for a forwarded query that failed (upstream error, cap, shutdown).
// message is the forwarded query, its question is copied; query is its parsed form
size_t process_build_servfail(const uint8_t *message, const Dns_query *query, Dns_response *response);

#endif
