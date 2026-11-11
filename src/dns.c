#include <string.h>

#include "dns.h"

#define DNS_MAX_NAME_SIZE 255
#define DNS_MAX_LABEL_SIZE 63

// Header layout: ID (2) | flags (2) | QDCOUNT | ANCOUNT | NSCOUNT | ARCOUNT (2 each)
// flags byte 2: QR(7) OPCODE(6-3) AA(2) TC(1) RD(0)
// flags byte 3: RA(7) Z(6) AD(5) CD(4) RCODE(3-0)
#define FLAG_QR 0x80
#define MASK_OPCODE 0x78
#define FLAG_RD 0x01
#define FLAG_RA 0x80
#define FLAG_CD 0x10

static uint16_t read_u16(const uint8_t *data) {
    return (uint16_t)((data[0] << 8) | data[1]);
}

static uint8_t ascii_lower(uint8_t byte) { // DNS case-insensitivity covers ASCII letters only (RFC 4343)
    if (byte >= 'A' && byte <= 'Z') {
        return (uint8_t)(byte - 'A' + 'a');
    }
    return byte;
}

static void write_u16(uint8_t *data, uint16_t value) {
    data[0] = (uint8_t)(value >> 8);
    data[1] = (uint8_t)(value & 0xFF);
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

uint16_t dns_get_qdcount(const uint8_t *message) {
    return read_u16(message + 4);
}

size_t dns_question_length(const uint8_t *message, size_t length) {
    size_t position = DNS_HEADER_SIZE;
    size_t name_size = 0;

    if (length < DNS_HEADER_SIZE) {
        return 0;
    }
    while (1) {
        if (position >= length) {
            return 0; // name runs past the message
        }
        uint8_t label_length = message[position];
        if (label_length == 0) {
            name_size += 1;
            position += 1;
            break;
        }
        if (label_length > DNS_MAX_LABEL_SIZE) {
            return 0; // 64..191 reserved, 192..255 compression pointer
        }
        name_size += 1 + label_length;
        if (name_size > DNS_MAX_NAME_SIZE) {
            return 0;
        }
        position += 1 + label_length;
    }
    if (position + 4 > length) {
        return 0; // QTYPE and QCLASS run past the message
    }
    return position + 4 - DNS_HEADER_SIZE;
}

int dns_same_question(const uint8_t *first, size_t first_length, const uint8_t *second, size_t second_length) {
    size_t question_length = dns_question_length(first, first_length);

    if (question_length == 0 || dns_question_length(second, second_length) != question_length) {
        return 0;
    }
    const uint8_t *a = first + DNS_HEADER_SIZE;
    const uint8_t *b = second + DNS_HEADER_SIZE;
    size_t name_length = question_length - 4;

    // Both names have the same label structure only if the length octets are equal too;
    // comparing every byte case-insensitively covers that (length octets are < 64, not letters)
    for (size_t i = 0; i < name_length; ++i) {
        if (ascii_lower(a[i]) != ascii_lower(b[i])) {
            return 0;
        }
    }
    if (memcmp(a + name_length, b + name_length, 4) != 0) { // QTYPE and QCLASS exactly
        return 0;
    }
    return 1;
}

size_t dns_build_servfail(const uint8_t *query, uint16_t id, uint8_t *out) {
    memset(out, 0, DNS_HEADER_SIZE);
    write_u16(out, id);
    out[2] = FLAG_QR | (query[2] & MASK_OPCODE) | (query[2] & FLAG_RD); // AA = TC = 0
    out[3] = FLAG_RA | (query[3] & FLAG_CD) | DNS_RCODE_SERVFAIL;      // Z = AD = 0
    // QDCOUNT = ANCOUNT = NSCOUNT = ARCOUNT = 0 (already zeroed)
    return DNS_HEADER_SIZE;
}
