#include <string.h>

#include "process.h"

// Response built by the proxy itself. OPT only if the query passed step 6 and carried one
static void build_response(Process_result *result, const uint8_t *message, int rcode, int authoritative) {
    dns_response_start(&result->response, message, &result->query, rcode, authoritative);
    if (result->query.has_opt) {
        dns_response_add_opt(&result->response);
    }
}

static void reject(Process_result *result, const uint8_t *message, int rcode) {
    result->verdict = VERDICT_INVALID;
    build_response(result, message, rcode, 0);
}

void process_message(const uint8_t *message, size_t length, const Local_data *local, Process_result *result) {
    Dns_sections sections;

    memset(&result->query, 0, sizeof(result->query));
    result->response.length = 0;

    // 1. shorter than a header, 2. a response (QR = 1): dropped without an answer
    if (length < DNS_HEADER_SIZE || dns_is_response(message)) {
        result->verdict = VERDICT_DROPPED;
        return;
    }
    dns_read_header(message, &result->query);

    // 3. only standard queries are supported
    if (dns_get_opcode(message) != DNS_OPCODE_QUERY) {
        reject(result, message, DNS_RCODE_NOTIMP);
        return;
    }
    // 4. exactly one question (RFC 9619)
    if (dns_get_qdcount(message) != 1) {
        reject(result, message, DNS_RCODE_FORMERR);
        return;
    }
    // 5. the question must parse; from now on responses carry it
    if (dns_parse_question(message, length, &result->query) != 0) {
        reject(result, message, DNS_RCODE_FORMERR);
        return;
    }
    // 6. the other sections must be skippable, at most one OPT, only in the additional
    //    section with the root owner. Other records and the OPT version are not checked
    size_t question_end = result->query.question_offset + result->query.question_length;
    if (dns_scan_sections(message, length, question_end, &sections) != 0
        || sections.opt_count > 1 || sections.opt_misplaced) {
        reject(result, message, DNS_RCODE_FORMERR);
        return;
    }
    if (sections.opt_count == 1) {
        result->query.has_opt = 1;
        result->query.udp_size = sections.opt_udp_size;
    }
    // 7. only the Internet class (CH, HS, ANY, ... are not implemented)
    if (result->query.qclass != DNS_CLASS_IN) {
        reject(result, message, DNS_RCODE_NOTIMP);
        return;
    }
    // 8. zone transfers are refused
    if (result->query.qtype == DNS_TYPE_AXFR || result->query.qtype == DNS_TYPE_IXFR) {
        reject(result, message, DNS_RCODE_REFUSED);
        return;
    }

    // 9. a loaded zone wins over blocklists, everything else goes to the upstream
    const uint8_t *qname = message + result->query.question_offset;
    const Zone *zone = zone_set_find(local->zones, qname, result->query.question_length - 4);
    if (zone != NULL) {
        result->verdict = VERDICT_LOCAL;
        zone_answer(local->zones, zone, message, &result->query, &result->response);
        if (result->query.has_opt) {
            dns_response_add_opt(&result->response);
        }
        return;
    }
    if (blocklist_matches(local->blocklist, qname)) {
        // NXDOMAIN whatever the QTYPE, empty answer and authority, nothing goes to the upstream
        result->verdict = VERDICT_BLOCKED;
        build_response(result, message, DNS_RCODE_NXDOMAIN, 0);
        return;
    }
    result->verdict = VERDICT_FORWARDED;
}

size_t process_build_servfail(const uint8_t *message, const Dns_query *query, Dns_response *response) {
    dns_response_start(response, message, query, DNS_RCODE_SERVFAIL, 0);
    if (query->has_opt) {
        dns_response_add_opt(response);
    }
    return response->length;
}
