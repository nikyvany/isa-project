#ifndef BLOCKLIST_H
#define BLOCKLIST_H

#include <stddef.h>
#include <stdint.h>

// Blocked names from all -b files in one hash table. A name is stored in lower case without
// the trailing dot ("ads.example.com"); a query is blocked if its name or any of its
// ancestors on a label boundary is stored (the entry blocks its whole subtree)

typedef struct {
    size_t name_offset;  // the name in Blocklist.names, 0 = empty slot
    uint32_t hash;
    uint16_t name_length;
} Blocklist_slot;

typedef struct {
    char *names;             // all names one after another, each terminated by NUL
    size_t names_length;
    size_t names_capacity;
    Blocklist_slot *slots;   // open addressing, the number of slots is a power of two
    size_t slot_count;
    size_t entry_count;
} Blocklist;

void blocklist_init(Blocklist *blocklist);

// Reads one blocklist file and adds its entries. On a format error prints
// "<file>:<line>: <message>" on stderr. Returns 0 or EX_CONFIG
int blocklist_load(Blocklist *blocklist, const char *path);

// 1 if the QNAME (wire format, already validated, starting at qname) is blocked, else 0
int blocklist_matches(const Blocklist *blocklist, const uint8_t *qname);

void blocklist_free(Blocklist *blocklist);

#endif
