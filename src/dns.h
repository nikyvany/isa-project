#ifndef DNS_H
#define DNS_H

#include <stddef.h>
#include <stdint.h>

// Basic access to DNS messages in wire format (RFC 1035 §4.1)

#define DNS_HEADER_SIZE 12
#define DNS_MAX_MESSAGE_SIZE 65535

#define DNS_OPCODE_QUERY 0
#define DNS_RCODE_SERVFAIL 2

uint16_t dns_get_id(const uint8_t *message);
void dns_set_id(uint8_t *message, uint16_t id);
int dns_is_response(const uint8_t *message);     // QR bit
int dns_get_opcode(const uint8_t *message);
uint16_t dns_get_qdcount(const uint8_t *message);

// Length of the question (QNAME + QTYPE + QCLASS) that starts right after the header,
// 0 if it does not parse (bad label length, compression pointer, name > 255, runs past the end)
size_t dns_question_length(const uint8_t *message, size_t length);

// 1 if both messages carry the same question (QNAME compared case-insensitively), else 0
int dns_same_question(const uint8_t *first, size_t first_length, const uint8_t *second, size_t second_length);

// Builds a SERVFAIL answer to the query into out (at least DNS_HEADER_SIZE bytes) with the
// given ID: QR=1, OPCODE/RD/CD copied, RA=1, all counts 0. Returns the message length.
// TODO: copy the parsed question and add OPT (needs message processing from phase 4)
size_t dns_build_servfail(const uint8_t *query, uint16_t id, uint8_t *out);

#endif
