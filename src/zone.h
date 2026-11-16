#ifndef ZONE_H
#define ZONE_H

#include <stddef.h>
#include <stdint.h>

#include "dns.h"

// Zones loaded from -z files. Names are kept in wire format (length octets, terminating zero)
// in the case written in the zone file and are compared case-insensitively

typedef struct {
    uint16_t type;
    uint32_t ttl;
    uint16_t data_length;
    uint8_t *data;           // RDATA in wire format, names uncompressed
} Zone_record;

// One name of a zone: an owner of records, or an ancestor of one (then it has no records,
// but it exists: NOERROR with an empty answer, not NXDOMAIN)
typedef struct {
    uint8_t *name;           // NULL = empty slot of the hash table
    size_t name_length;
    uint32_t hash;
    Zone_record *records;
    size_t record_count;
    size_t record_capacity;
    int has_skipped;         // owns a record of an unsupported type (skipped, but the name exists)
} Zone_node;

typedef struct {
    uint8_t apex[DNS_MAX_NAME_SIZE];   // owner of the SOA = origin of the zone file
    size_t apex_length;
    Zone_node *nodes;        // open addressing, the number of slots is a power of two
    size_t node_capacity;
    size_t node_count;
} Zone;

typedef struct {
    Zone *zones;
    size_t count;
} Zone_set;

void zone_set_init(Zone_set *set);

// Reads one zone file and adds the zone. On an error prints "<file>:<line>: <message>" on
// stderr and returns EX_CONFIG (EX_OSERR when out of memory). Skipped records give a warning
int zone_load(Zone_set *set, const char *path);

// The zone the name (wire format) belongs to: the longest apex at or above it, NULL if none
const Zone *zone_set_find(const Zone_set *set, const uint8_t *name, size_t name_length);

// The node of the name in the zone, NULL if the name does not exist there
const Zone_node *zone_find_node(const Zone *zone, const uint8_t *name, size_t name_length);

// Starts the authoritative response of a query whose name belongs to zone: answer section,
// RCODE and the SOA of negative responses. OPT is not added
void zone_answer(const Zone_set *set, const Zone *zone, const uint8_t *message, const Dns_query *query,
                 Dns_response *response);

void zone_set_free(Zone_set *set);

#endif
