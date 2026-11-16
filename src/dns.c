#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "dns.h"

#define DNS_MAX_LABEL_SIZE 63
#define DNS_RECORD_FIXED_SIZE 10     // TYPE, CLASS, TTL, RDLENGTH after the owner name
#define DNS_OPT_RECORD_SIZE 11       // root owner (1) + fixed part (10) with RDLENGTH 0

// Header layout: ID (2) | flags (2) | QDCOUNT | ANCOUNT | NSCOUNT | ARCOUNT (2 each)
// flags byte 2: QR(7) OPCODE(6-3) AA(2) TC(1) RD(0)
// flags byte 3: RA(7) Z(6) AD(5) CD(4) RCODE(3-0)
#define FLAG_QR 0x80
#define MASK_OPCODE 0x78
#define FLAG_AA 0x04
#define FLAG_TC 0x02
#define FLAG_RD 0x01
#define FLAG_RA 0x80
#define FLAG_CD 0x10
#define MASK_RCODE 0x0F

#define OFFSET_QDCOUNT 4
#define OFFSET_ANCOUNT 6
#define OFFSET_NSCOUNT 8
#define OFFSET_ARCOUNT 10

// Label length octet: 0..63 label, 64..191 reserved (extended labels), 192..255 compression pointer
#define LABEL_POINTER 0xC0

typedef struct {
    int value;
    const char *text;   // text form used in the log, e.g. "AAAA, MX, SOA"
} Dns_record_type;

// IANA "Resource Record (RR) TYPEs" registry (used by the query log and the zone file parser).
// 255 is "*" in the registry, the query log uses ANY
static const Dns_record_type dns_record_types[] = {
    {1, "A"}, {2, "NS"}, {3, "MD"}, {4, "MF"}, {5, "CNAME"}, {6, "SOA"}, {7, "MB"}, {8, "MG"},
    {9, "MR"}, {10, "NULL"}, {11, "WKS"}, {12, "PTR"}, {13, "HINFO"}, {14, "MINFO"}, {15, "MX"},
    {16, "TXT"}, {17, "RP"}, {18, "AFSDB"}, {19, "X25"}, {20, "ISDN"}, {21, "RT"}, {22, "NSAP"},
    {23, "NSAP-PTR"}, {24, "SIG"}, {25, "KEY"}, {26, "PX"}, {27, "GPOS"}, {28, "AAAA"}, {29, "LOC"},
    {30, "NXT"}, {31, "EID"}, {32, "NIMLOC"}, {33, "SRV"}, {34, "ATMA"}, {35, "NAPTR"}, {36, "KX"},
    {37, "CERT"}, {38, "A6"}, {39, "DNAME"}, {40, "SINK"}, {41, "OPT"}, {42, "APL"}, {43, "DS"},
    {44, "SSHFP"}, {45, "IPSECKEY"}, {46, "RRSIG"}, {47, "NSEC"}, {48, "DNSKEY"}, {49, "DHCID"},
    {50, "NSEC3"}, {51, "NSEC3PARAM"}, {52, "TLSA"}, {53, "SMIMEA"}, {55, "HIP"}, {56, "NINFO"},
    {57, "RKEY"}, {58, "TALINK"}, {59, "CDS"}, {60, "CDNSKEY"}, {61, "OPENPGPKEY"}, {62, "CSYNC"},
    {63, "ZONEMD"}, {64, "SVCB"}, {65, "HTTPS"}, {66, "DSYNC"}, {67, "HHIT"}, {68, "BRID"},
    {99, "SPF"}, {100, "UINFO"}, {101, "UID"}, {102, "GID"}, {103, "UNSPEC"}, {104, "NID"},
    {105, "L32"}, {106, "L64"}, {107, "LP"}, {108, "EUI48"}, {109, "EUI64"}, {128, "NXNAME"},
    {249, "TKEY"}, {250, "TSIG"}, {251, "IXFR"}, {252, "AXFR"}, {253, "MAILB"}, {254, "MAILA"},
    {255, "ANY"}, {256, "URI"}, {257, "CAA"}, {258, "AVC"}, {259, "DOA"}, {260, "AMTRELAY"},
    {261, "RESINFO"}, {262, "WALLET"}, {263, "CLA"}, {264, "IPN"}, {32768, "TA"}, {32769, "DLV"},
};

// Big-endian conversion taken from the internet
static uint16_t read_u16(const uint8_t *data) {
    return (uint16_t)((data[0] << 8) | data[1]);
}

static void write_u16(uint8_t *data, uint16_t value) {
    data[0] = (uint8_t)(value >> 8);
    data[1] = (uint8_t)(value & 0xFF);
}

static uint8_t ascii_lower(uint8_t byte) { // DNS case-insensitivity covers ASCII letters only (RFC 4343)
    if (byte >= 'A' && byte <= 'Z') {
        return (uint8_t)(byte - 'A' + 'a');
    }
    return byte;
}

uint16_t dns_get_id(const uint8_t *message) {
    return read_u16(message);
}

void dns_set_id(uint8_t *message, uint16_t id) {
    write_u16(message, id);
}

int dns_is_response(const uint8_t *message) {
    if (message[2] & FLAG_QR) {
        return 1;
    }
    return 0;
}

int dns_get_opcode(const uint8_t *message) {
    return (message[2] & MASK_OPCODE) >> 3;
}

int dns_get_rcode(const uint8_t *message) {
    return message[3] & MASK_RCODE;
}

uint16_t dns_get_qdcount(const uint8_t *message) {
    return read_u16(message + OFFSET_QDCOUNT);
}

void dns_read_header(const uint8_t *message, Dns_query *query) {
    memset(query, 0, sizeof(*query));
    query->id = read_u16(message);
    query->flags[0] = message[2];
    query->flags[1] = message[3];
}

// Appends one label octet in presentation form (RFC 1035 §5.1, as dig prints it):
// letters in lower case, special characters as \c, octets outside 0x21..0x7E as \DDD
static size_t append_label_octet(char *text, size_t text_length, uint8_t octet) {
    uint8_t lower = ascii_lower(octet);

    if (lower < 0x21 || lower > 0x7E) {
        snprintf(text + text_length, 5, "\\%03u", (unsigned int)lower);
        return text_length + 4;
    }
    if (strchr(".;()@$\"\\", lower) != NULL) {
        text[text_length] = '\\';
        text[text_length + 1] = (char)lower;
        return text_length + 2;
    }
    text[text_length] = (char)lower;
    return text_length + 1;
}

// Reads the uncompressed QNAME at offset. text may be NULL. Returns the offset after the name or 0
static size_t parse_question_name(const uint8_t *message, size_t length, size_t offset, char *text) {
    size_t position = offset;
    size_t name_size = 0;
    size_t text_length = 0;

    while (1) {
        if (position >= length) {
            return 0; // name runs past the message
        }
        uint8_t label_length = message[position];
        if (label_length == 0) {
            break;
        }
        if (label_length > DNS_MAX_LABEL_SIZE) {
            return 0; // 64..191 reserved, 192..255 compression pointer: both rejected in a question
        }
        name_size += 1 + label_length;
        if (name_size + 1 > DNS_MAX_NAME_SIZE) { // + 1: the terminating root label
            return 0;
        }
        if (position + 1 + label_length > length) {
            return 0;
        }
        if (text != NULL) {
            for (size_t i = 0; i < label_length; ++i) {
                text_length = append_label_octet(text, text_length, message[position + 1 + i]);
            }
            text[text_length] = '.';
            text_length++;
        }
        position += 1 + label_length;
    }

    if (text != NULL) {
        if (text_length == 0) {
            text[text_length] = '.'; // the root name
            text_length++;
        }
        text[text_length] = '\0';
    }
    return position + 1;
}

int dns_parse_question(const uint8_t *message, size_t length, Dns_query *query) {
    size_t name_end = parse_question_name(message, length, DNS_HEADER_SIZE, query->name);

    if (name_end == 0 || name_end + 4 > length) {
        query->name[0] = '\0';
        return -1; // QTYPE and QCLASS run past the message
    }
    query->question_offset = DNS_HEADER_SIZE;
    query->question_length = name_end + 4 - DNS_HEADER_SIZE;
    query->qtype = read_u16(message + name_end);
    query->qclass = read_u16(message + name_end + 2);
    return 0;
}

// Skips a name that may end with a compression pointer (allowed outside the question).
// Returns the offset after the name or 0 if it runs past the message or uses a reserved label type
static size_t skip_name(const uint8_t *message, size_t length, size_t offset) {
    size_t position = offset;

    while (1) {
        if (position >= length) {
            return 0;
        }
        uint8_t label_length = message[position];
        if (label_length == 0) {
            return position + 1;
        }
        if ((label_length & LABEL_POINTER) == LABEL_POINTER) {
            if (position + 2 > length) {
                return 0;
            }
            return position + 2; // the pointer ends the name, its target need not be followed to skip it
        }
        if (label_length > DNS_MAX_LABEL_SIZE) {
            return 0;
        }
        position += 1 + label_length;
    }
}

int dns_scan_sections(const uint8_t *message, size_t length, size_t offset, Dns_sections *sections) {
    // Records of the answer, authority and additional section follow each other
    unsigned int section_counts[3] = {
        read_u16(message + OFFSET_ANCOUNT),
        read_u16(message + OFFSET_NSCOUNT),
        read_u16(message + OFFSET_ARCOUNT),
    };
    size_t position = offset;

    memset(sections, 0, sizeof(*sections));
    for (int section = 0; section < 3; ++section) {
        for (unsigned int i = 0; i < section_counts[section]; ++i) {
            size_t record_start = position;
            size_t name_end = skip_name(message, length, position);
            if (name_end == 0 || name_end + DNS_RECORD_FIXED_SIZE > length) {
                return -1;
            }
            uint16_t type = read_u16(message + name_end);
            uint16_t record_class = read_u16(message + name_end + 2);
            uint16_t data_length = read_u16(message + name_end + 8);
            size_t record_end = name_end + DNS_RECORD_FIXED_SIZE + data_length;
            if (record_end > length) {
                return -1;
            }

            if (type == DNS_TYPE_OPT) {
                int root_owner = 0;
                if (name_end == record_start + 1) { // the owner is the single zero octet
                    root_owner = 1;
                }
                if (section != 2 || !root_owner) {
                    sections->opt_misplaced = 1;
                }
                if (sections->opt_count == 0) {
                    sections->opt_offset = record_start;
                    sections->opt_length = record_end - record_start;
                    sections->opt_udp_size = record_class; // RFC 6891: CLASS = requestor's payload size
                }
                sections->opt_count++;
            }
            position = record_end;
        }
    }
    return 0;
}

int dns_same_question(const uint8_t *first, size_t first_length, const uint8_t *second, size_t second_length) {
    size_t first_end = parse_question_name(first, first_length, DNS_HEADER_SIZE, NULL);
    size_t second_end = parse_question_name(second, second_length, DNS_HEADER_SIZE, NULL);

    if (first_end == 0 || first_end != second_end || first_end + 4 > first_length || second_end + 4 > second_length) {
        return 0;
    }
    // Both names have the same label structure only if the length octets are equal too;
    // comparing every byte case-insensitively covers that (length octets are < 64, not letters)
    for (size_t i = DNS_HEADER_SIZE; i < first_end; ++i) {
        if (ascii_lower(first[i]) != ascii_lower(second[i])) {
            return 0;
        }
    }
    if (memcmp(first + first_end, second + first_end, 4) != 0) { // QTYPE and QCLASS exactly
        return 0;
    }
    return 1;
}

void dns_response_start(Dns_response *response, const uint8_t *message, const Dns_query *query,
                        int rcode, int authoritative) {
    uint8_t *header = response->data;

    memset(header, 0, DNS_HEADER_SIZE);
    write_u16(header, query->id);
    header[2] = FLAG_QR | (query->flags[0] & MASK_OPCODE) | (query->flags[0] & FLAG_RD); // TC = 0
    if (authoritative) {
        header[2] |= FLAG_AA;
    }
    header[3] = FLAG_RA | (query->flags[1] & FLAG_CD) | (uint8_t)(rcode & MASK_RCODE); // Z = AD = 0
    response->length = DNS_HEADER_SIZE;

    if (query->question_length > 0) {
        memcpy(response->data + DNS_HEADER_SIZE, message + query->question_offset, query->question_length);
        response->length += query->question_length;
        write_u16(header + OFFSET_QDCOUNT, 1);
    }
}

static void write_bare_opt(uint8_t *out) {
    out[0] = 0;                                  // owner: root
    write_u16(out + 1, DNS_TYPE_OPT);
    write_u16(out + 3, DNS_EDNS_UDP_SIZE);       // CLASS: our UDP payload size
    memset(out + 5, 0, 4);                       // TTL: extended RCODE 0, version 0, flags 0
    write_u16(out + 9, 0);                       // RDLENGTH: no options
}

void dns_response_add_opt(Dns_response *response) {
    write_bare_opt(response->data + response->length);
    response->length += DNS_OPT_RECORD_SIZE;
    write_u16(response->data + OFFSET_ARCOUNT, read_u16(response->data + OFFSET_ARCOUNT) + 1);
}

size_t dns_udp_limit(const Dns_query *query) {
    if (!query->has_opt) {
        return DNS_UDP_LIMIT;
    }
    // RFC 6891: values below 512 are treated as 512
    if (query->udp_size < DNS_UDP_LIMIT) {
        return DNS_UDP_LIMIT;
    }
    if (query->udp_size > DNS_EDNS_UDP_SIZE) {
        return DNS_EDNS_UDP_SIZE;
    }
    return query->udp_size;
}

size_t dns_truncate(uint8_t *response, size_t length, size_t limit, const Dns_query *query) {
    if (length <= limit) {
        return length;
    }

    // The question of the response itself (for forwarded responses it equals the query's)
    size_t position = DNS_HEADER_SIZE;
    int has_question = 0;
    if (dns_get_qdcount(response) == 1) {
        size_t name_end = parse_question_name(response, length, DNS_HEADER_SIZE, NULL);
        if (name_end != 0 && name_end + 4 <= length) {
            position = name_end + 4;
            has_question = 1;
        }
    }

    // Its own OPT, if the query had one and it fits into the limit; otherwise a bare OPT
    size_t opt_offset = 0;
    size_t opt_length = 0;
    if (query->has_opt && has_question) {
        Dns_sections sections;
        if (dns_scan_sections(response, length, position, &sections) == 0 && sections.opt_count > 0
            && position + sections.opt_length <= limit) {
            opt_offset = sections.opt_offset;
            opt_length = sections.opt_length;
        }
    }

    response[2] |= FLAG_TC;
    if (has_question) {
        write_u16(response + OFFSET_QDCOUNT, 1);
    } else {
        write_u16(response + OFFSET_QDCOUNT, 0);
    }
    write_u16(response + OFFSET_ANCOUNT, 0);
    write_u16(response + OFFSET_NSCOUNT, 0);
    write_u16(response + OFFSET_ARCOUNT, 0);

    if (query->has_opt) {
        if (opt_length > 0) {
            memmove(response + position, response + opt_offset, opt_length); // the OPT lies after position
            position += opt_length;
        } else {
            write_bare_opt(response + position);
            position += DNS_OPT_RECORD_SIZE;
        }
        write_u16(response + OFFSET_ARCOUNT, 1);
    }
    return position;
}

const char *dns_type_text(uint16_t type) {
    for (size_t i = 0; i < sizeof(dns_record_types) / sizeof(dns_record_types[0]); ++i) {
        if (dns_record_types[i].value == type) {
            return dns_record_types[i].text;
        }
    }
    return NULL;
}

int dns_type_from_text(const char *text) {
    for (size_t i = 0; i < sizeof(dns_record_types) / sizeof(dns_record_types[0]); ++i) {
        if (strcasecmp(dns_record_types[i].text, text) == 0) {
            return dns_record_types[i].value;
        }
    }

    // Generic form TYPE<n> of RFC 3597, accepted only for a registered value
    if (strncasecmp(text, "TYPE", 4) != 0 || text[4] == '\0' || strlen(text) > 9) {
        return -1;
    }
    for (size_t i = 4; text[i] != '\0'; ++i) {
        if (text[i] < '0' || text[i] > '9') {
            return -1;
        }
    }
    long value = strtol(text + 4, NULL, 10);
    if (value > 65535 || dns_type_text((uint16_t)value) == NULL) {
        return -1;
    }
    return (int)value;
}

void dns_response_set_rcode(Dns_response *response, int rcode) {
    response->data[3] = (uint8_t)((response->data[3] & ~MASK_RCODE) | (rcode & MASK_RCODE));
}

int dns_response_add_record(Dns_response *response, int section, const uint8_t *owner, size_t owner_length,
                            uint16_t type, uint32_t ttl, const uint8_t *data, uint16_t data_length) {
    static const size_t count_offsets[3] = {OFFSET_ANCOUNT, OFFSET_NSCOUNT, OFFSET_ARCOUNT};
    size_t record_length = owner_length + DNS_RECORD_FIXED_SIZE + data_length;
    uint8_t *out = response->data + response->length;

    // room is kept for the OPT that may still follow
    if (response->length + record_length + DNS_OPT_RECORD_SIZE > DNS_MAX_MESSAGE_SIZE) {
        return -1;
    }
    memcpy(out, owner, owner_length);
    out += owner_length;
    write_u16(out, type);
    write_u16(out + 2, DNS_CLASS_IN);
    write_u16(out + 4, (uint16_t)(ttl >> 16));
    write_u16(out + 6, (uint16_t)(ttl & 0xFFFF));
    write_u16(out + 8, data_length);
    memcpy(out + DNS_RECORD_FIXED_SIZE, data, data_length);
    response->length += record_length;

    uint8_t *count = response->data + count_offsets[section];
    write_u16(count, read_u16(count) + 1);
    return 0;
}
