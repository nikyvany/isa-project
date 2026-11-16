#ifndef DNS_H
#define DNS_H

#include <stddef.h>
#include <stdint.h>

// Basic access to DNS messages in wire format (RFC 1035) and building of responses

#define DNS_HEADER_SIZE 12
#define DNS_MAX_MESSAGE_SIZE 65535
#define DNS_MAX_NAME_SIZE 255        // wire format, length octets included
// Text form "www.example.com." with escapes and the terminating NUL: one octet of a label
// takes up to 4 characters (\DDD), 253 octets + 1 dot + NUL fit
#define DNS_NAME_TEXT_SIZE 1024

#define DNS_UDP_LIMIT 512            // UDP response limit without OPT (RFC 1035)
#define DNS_EDNS_UDP_SIZE 1232       // payload size in our OPT, upper clamp of the client's size

#define DNS_OPCODE_QUERY 0

#define DNS_RCODE_NOERROR 0
#define DNS_RCODE_FORMERR 1
#define DNS_RCODE_SERVFAIL 2
#define DNS_RCODE_NXDOMAIN 3
#define DNS_RCODE_NOTIMP 4
#define DNS_RCODE_REFUSED 5

#define DNS_TYPE_A 1
#define DNS_TYPE_NS 2
#define DNS_TYPE_CNAME 5
#define DNS_TYPE_SOA 6
#define DNS_TYPE_MX 15
#define DNS_TYPE_AAAA 28
#define DNS_TYPE_OPT 41
#define DNS_TYPE_IXFR 251
#define DNS_TYPE_AXFR 252
#define DNS_TYPE_ANY 255
#define DNS_CLASS_IN 1

// Sections of a response, in the order they are written
#define DNS_SECTION_ANSWER 0
#define DNS_SECTION_AUTHORITY 1
#define DNS_SECTION_ADDITIONAL 2

// What the proxy reads from a query. Filled step by step by the message processing:
// id and flags always, the question after step 5, has_opt / udp_size after step 6
typedef struct {
    uint16_t id;                     // client's ID, used in every response
    uint8_t flags[2];                // header bytes 2 and 3 (OPCODE, RD, CD are copied to responses)
    size_t question_offset;          // the question in the message (copied byte-for-byte),
    size_t question_length;          // question_length 0: not parsed, responses carry QDCOUNT 0
    uint16_t qtype;
    uint16_t qclass;
    char name[DNS_NAME_TEXT_SIZE];   // QNAME in presentation form: lower case, escaped, trailing dot, "." for the root
    int has_opt;                     // the query carries an OPT record (valid after step 6)
    uint16_t udp_size;               // payload size advertised in the OPT
} Dns_query;

// Records found when walking the sections after the question
typedef struct {
    int opt_count;                   // number of OPT records in any section
    int opt_misplaced;               // an OPT outside the additional section or with a non-root owner
    size_t opt_offset;               // the first OPT record in the message (whole record)
    size_t opt_length;
    uint16_t opt_udp_size;           // CLASS of the first OPT = advertised UDP payload size
} Dns_sections;

// A response being built, always fits into one DNS message
typedef struct {
    uint8_t data[DNS_MAX_MESSAGE_SIZE];
    size_t length;
} Dns_response;

uint16_t dns_get_id(const uint8_t *message);
void dns_set_id(uint8_t *message, uint16_t id);
int dns_is_response(const uint8_t *message);     // QR bit
int dns_get_opcode(const uint8_t *message);
int dns_get_rcode(const uint8_t *message);
uint16_t dns_get_qdcount(const uint8_t *message);

// Mnemonic of a type from the IANA registry ("AAAA"), NULL if the value is not registered
const char *dns_type_text(uint16_t type);

// Value of a registered type given by its mnemonic (case-insensitive) or as TYPE<n>, else -1
int dns_type_from_text(const char *text);

// Fills id and flags of query from the header (the message has at least DNS_HEADER_SIZE octets)
void dns_read_header(const uint8_t *message, Dns_query *query);

// Parses the question that starts right after the header: fills question_offset/length,
// qtype, qclass and name. Returns 0, or -1 if it does not parse (label length 64..191,
// compression pointer, name over 255 octets, or name / QTYPE / QCLASS past the message)
int dns_parse_question(const uint8_t *message, size_t length, Dns_query *query);

// Walks all records after the question (offset = end of the question) and finds OPT records.
// Returns 0, or -1 if some record cannot be skipped
int dns_scan_sections(const uint8_t *message, size_t length, size_t offset, Dns_sections *sections);

// 1 if both messages carry the same question (QNAME compared case-insensitively), else 0
int dns_same_question(const uint8_t *first, size_t first_length, const uint8_t *second, size_t second_length);

// Starts a response built by the proxy: QR = 1, OPCODE / RD / CD copied, RA = 1, AD = Z = 0,
// the client's ID and the question copied from message (QDCOUNT 0 if it was not parsed)
void dns_response_start(Dns_response *response, const uint8_t *message, const Dns_query *query,
                        int rcode, int authoritative);

void dns_response_set_rcode(Dns_response *response, int rcode);

// Appends one record (class IN, owner and data in wire format, names uncompressed) to the
// section and increases its count. Sections must be filled in order. Returns 0, or -1 if the
// record would not fit into a message together with an OPT
int dns_response_add_record(Dns_response *response, int section, const uint8_t *owner, size_t owner_length,
                            uint16_t type, uint32_t ttl, const uint8_t *data, uint16_t data_length);

// Appends a bare OPT record: root owner, payload size 1232, version 0, no options
void dns_response_add_opt(Dns_response *response);

// UDP response limit for the query: 512 without OPT, otherwise its size clamped to 512..1232
size_t dns_udp_limit(const Dns_query *query);

// Replaces a response longer than limit by its own header with TC = 1 and ANCOUNT = NSCOUNT = 0,
// its question, and its own OPT if the query had one (a bare OPT if it has none).
// Returns the new length (the response is changed in place) or the old one if it fits
size_t dns_truncate(uint8_t *response, size_t length, size_t limit, const Dns_query *query);

#endif
