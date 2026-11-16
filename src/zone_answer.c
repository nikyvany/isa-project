#include "zone.h"

#define MAX_CNAME_HOPS 8   // CNAMEs followed after the first one

static const Zone_record *find_record(const Zone_node *node, uint16_t type) {
    for (size_t i = 0; i < node->record_count; ++i) {
        if (node->records[i].type == type) {
            return &node->records[i];
        }
    }
    return NULL;
}

// Records of the queried type (every record for ANY) into the answer. Returns how many were added
static size_t add_records(Dns_response *response, const Zone_node *node, const uint8_t *owner, size_t owner_length,
                          uint16_t qtype) {
    size_t added = 0;

    for (size_t i = 0; i < node->record_count; ++i) {
        const Zone_record *record = &node->records[i];
        if (qtype != DNS_TYPE_ANY && record->type != qtype) {
            continue;
        }
        if (dns_response_add_record(response, DNS_SECTION_ANSWER, owner, owner_length, record->type,
                                    record->ttl, record->data, record->data_length) != 0) {
            break; // over 64 KiB, cannot happen with reasonable zones
        }
        added++;
    }
    return added;
}

// SOA of the zone into the authority section, TTL min(SOA TTL, MINIMUM) (RFC 2308)
static void add_soa(Dns_response *response, const Zone *zone) {
    const Zone_node *apex = zone_find_node(zone, zone->apex, zone->apex_length);
    const Zone_record *soa = find_record(apex, DNS_TYPE_SOA); // every loaded zone has one
    const uint8_t *minimum_data = soa->data + soa->data_length - 4; // MINIMUM is the last field
    // Big-endian conversion taken from the internet
    uint32_t minimum = ((uint32_t)minimum_data[0] << 24) | ((uint32_t)minimum_data[1] << 16)
                       | ((uint32_t)minimum_data[2] << 8) | minimum_data[3];

    uint32_t ttl = soa->ttl;
    if (minimum < ttl) {
        ttl = minimum;
    }
    dns_response_add_record(response, DNS_SECTION_AUTHORITY, apex->name, apex->name_length, DNS_TYPE_SOA, ttl,
                            soa->data, soa->data_length);
}

static int was_visited(const Zone_node **visited, size_t count, const Zone_node *node) {
    for (size_t i = 0; i < count; ++i) {
        if (visited[i] == node) {
            return 1;
        }
    }
    return 0;
}

void zone_answer(const Zone_set *set, const Zone *zone, const uint8_t *message, const Dns_query *query,
                 Dns_response *response) {
    // The first owner is the QNAME as the client wrote it, later ones are CNAME targets
    const uint8_t *name = message + query->question_offset;
    size_t name_length = query->question_length - 4; // without QTYPE and QCLASS
    const Zone_node *visited[MAX_CNAME_HOPS + 1];    // owners of the CNAMEs already in the answer
    size_t cname_count = 0;

    dns_response_start(response, message, query, DNS_RCODE_NOERROR, 1);
    while (1) {
        const Zone_node *node = zone_find_node(zone, name, name_length);
        if (node == NULL) {
            dns_response_set_rcode(response, DNS_RCODE_NXDOMAIN);
            add_soa(response, zone);
            return;
        }

        const Zone_record *cname = find_record(node, DNS_TYPE_CNAME);
        if (cname == NULL || query->qtype == DNS_TYPE_CNAME || query->qtype == DNS_TYPE_ANY) {
            if (add_records(response, node, name, name_length, query->qtype) == 0) {
                add_soa(response, zone); // the name exists without the queried type
            }
            return;
        }

        // Follow the CNAME. A loop, too many hops, or a target outside all zones ends the
        // chain with NOERROR and without SOA
        if (cname_count == MAX_CNAME_HOPS + 1 || was_visited(visited, cname_count, node)) {
            return;
        }
        dns_response_add_record(response, DNS_SECTION_ANSWER, name, name_length, DNS_TYPE_CNAME, cname->ttl,
                                cname->data, cname->data_length);
        visited[cname_count] = node;
        cname_count++;

        name = cname->data;
        name_length = cname->data_length;
        zone = zone_set_find(set, name, name_length);
        if (zone == NULL) {
            return;
        }
    }
}
