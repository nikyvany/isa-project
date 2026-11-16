#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <stdarg.h>
#include <errno.h>
#include <arpa/inet.h>

#include "zone.h"
#include "cli.h"
#include "exit_codes.h"

#define MAX_LABEL_LENGTH 63
#define MAX_TTL 2147483647u
#define MAX_COUNTER 4294967295u
#define MAX_TOKENS 16              // the longest supported record (owner ttl IN SOA + 7 fields) has 11
#define MAX_RDATA_SIZE (2 * DNS_MAX_NAME_SIZE + 20)   // SOA: two names and five counters
#define INITIAL_NODE_CAPACITY 64
#define WHITESPACE " \t\r\n\v\f"

#define LOAD_ERROR -1              // format error, the message is already printed
#define LOAD_NO_MEMORY -2

// State of reading one zone file
typedef struct {
    const char *path;
    size_t line_number;
    Zone zone;
    int has_origin;                // zone.apex is known (from $ORIGIN or from the first SOA)
    int has_records;
    int has_default_ttl;           // $TTL seen
    uint32_t default_ttl;
    int has_previous_owner;        // for lines starting with whitespace
    uint8_t previous_owner[DNS_MAX_NAME_SIZE];
    size_t previous_owner_length;
    int soa_count;
    size_t soa_line;
} Zone_parser;

static int parse_error(const Zone_parser *parser, const char *format, ...) {
    va_list arguments;

    fprintf(stderr, "%s:%zu: ", parser->path, parser->line_number);
    va_start(arguments, format);
    vfprintf(stderr, format, arguments);
    va_end(arguments);
    fprintf(stderr, "\n");
    return LOAD_ERROR;
}

static uint8_t ascii_lower(uint8_t byte) {
    if (byte >= 'A' && byte <= 'Z') {
        return (uint8_t)(byte - 'A' + 'a');
    }
    return byte;
}

// FNV-1a of the name in lower case (length octets are below 64, lowering does not change them)
static uint32_t hash_name(const uint8_t *name, size_t length) {
    uint32_t hash = 2166136261u;

    for (size_t i = 0; i < length; ++i) {
        hash ^= ascii_lower(name[i]);
        hash *= 16777619u;
    }
    return hash;
}

static int names_equal(const uint8_t *first, size_t first_length, const uint8_t *second, size_t second_length) {
    if (first_length != second_length) {
        return 0;
    }
    for (size_t i = 0; i < first_length; ++i) {
        if (ascii_lower(first[i]) != ascii_lower(second[i])) {
            return 0;
        }
    }
    return 1;
}

// 1 if the name is the apex or below it: the apex must be its suffix starting at a label
static int name_is_below(const uint8_t *name, size_t name_length, const uint8_t *apex, size_t apex_length) {
    size_t position = 0;

    if (apex_length > name_length) {
        return 0;
    }
    while (name_length - position > apex_length) {
        position += 1 + name[position];
    }
    if (name_length - position != apex_length) {
        return 0;
    }
    return names_equal(name + position, apex_length, apex, apex_length);
}

// Wire name -> "home.lan." for messages (zone names contain only letters, digits, '-', '_', '*')
static void name_to_text(const uint8_t *name, char *out) {
    size_t position = 0;
    size_t length = 0;

    while (name[position] != 0) {
        memcpy(out + length, name + position + 1, name[position]);
        length += name[position];
        out[length] = '.';
        length++;
        position += 1 + name[position];
    }
    if (length == 0) {
        out[length] = '.';
        length++;
    }
    out[length] = '\0';
}

// --- the hash table of names

// Slot holding the name, or the empty slot where it belongs
static Zone_node *find_slot(const Zone *zone, const uint8_t *name, size_t length, uint32_t hash) {
    size_t mask = zone->node_capacity - 1;
    size_t index = hash & mask;

    while (1) {
        Zone_node *node = &zone->nodes[index];
        if (node->name == NULL) {
            return node;
        }
        if (node->hash == hash && names_equal(node->name, node->name_length, name, length)) {
            return node;
        }
        index = (index + 1) & mask; // the table is at most half full, an empty slot is always found
    }
}

const Zone_node *zone_find_node(const Zone *zone, const uint8_t *name, size_t name_length) {
    if (zone->node_capacity == 0) {
        return NULL;
    }
    const Zone_node *node = find_slot(zone, name, name_length, hash_name(name, name_length));
    if (node->name == NULL) {
        return NULL;
    }
    return node;
}

static int grow_nodes(Zone *zone) { // returns 0 on success
    size_t new_capacity = INITIAL_NODE_CAPACITY;
    if (zone->node_capacity > 0) {
        new_capacity = zone->node_capacity * 2;
    }
    Zone_node *new_nodes = calloc(new_capacity, sizeof(*new_nodes));
    if (new_nodes == NULL) {
        return -1;
    }

    Zone_node *old_nodes = zone->nodes;
    size_t old_capacity = zone->node_capacity;
    zone->nodes = new_nodes;
    zone->node_capacity = new_capacity;
    for (size_t i = 0; i < old_capacity; ++i) {
        if (old_nodes[i].name != NULL) {
            *find_slot(zone, old_nodes[i].name, old_nodes[i].name_length, old_nodes[i].hash) = old_nodes[i];
        }
    }
    free(old_nodes);
    return 0;
}

// The node of the name, a new empty one if it is not there yet. NULL if out of memory.
// The pointer is valid only until the next insertion (the table may grow and move the nodes)
static Zone_node *get_node(Zone *zone, const uint8_t *name, size_t length) {
    if ((zone->node_count + 1) * 2 > zone->node_capacity && grow_nodes(zone) != 0) {
        return NULL;
    }
    uint32_t hash = hash_name(name, length);
    Zone_node *node = find_slot(zone, name, length, hash);
    if (node->name != NULL) {
        return node;
    }
    node->name = malloc(length);
    if (node->name == NULL) {
        return NULL;
    }
    memcpy(node->name, name, length);
    node->name_length = length;
    node->hash = hash;
    zone->node_count++;
    return node;
}

static void free_zone(Zone *zone) {
    for (size_t i = 0; i < zone->node_capacity; ++i) {
        Zone_node *node = &zone->nodes[i];
        if (node->name == NULL) {
            continue;
        }
        for (size_t j = 0; j < node->record_count; ++j) {
            free(node->records[j].data);
        }
        free(node->records);
        free(node->name);
    }
    free(zone->nodes);
    memset(zone, 0, sizeof(*zone));
}

// --- reading the zone file

static int is_name_character(char character) {
    if ((character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z')
        || (character >= '0' && character <= '9') || character == '-' || character == '_' || character == '*') {
        return 1;
    }
    return 0;
}

// "@", an absolute name "a.b." or a relative one "a" (the origin is appended) -> wire format.
// Returns 0, or -1 if the name is invalid or relative while the origin is not known yet
static int parse_name(const Zone_parser *parser, const char *text, uint8_t *out, size_t *out_length) {
    size_t length = strlen(text);
    size_t position = 0;
    size_t label_start = 0;
    int absolute = 0;

    if (strcmp(text, "@") == 0) {
        if (!parser->has_origin) {
            return -1;
        }
        memcpy(out, parser->zone.apex, parser->zone.apex_length);
        *out_length = parser->zone.apex_length;
        return 0;
    }
    if (strcmp(text, ".") == 0) {
        out[0] = 0; // the root
        *out_length = 1;
        return 0;
    }
    if (text[length - 1] == '.') {
        absolute = 1;
        length--;
    }

    for (size_t i = 0; i <= length; ++i) {
        if (i < length && text[i] != '.') {
            if (!is_name_character(text[i])) {
                return -1;
            }
            continue;
        }
        size_t label_length = i - label_start;
        // + 1 for the length octet, + 1 for the terminating root label
        if (label_length == 0 || label_length > MAX_LABEL_LENGTH || position + 1 + label_length + 1 > DNS_MAX_NAME_SIZE) {
            return -1;
        }
        out[position] = (uint8_t)label_length;
        memcpy(out + position + 1, text + label_start, label_length);
        position += 1 + label_length;
        label_start = i + 1;
    }

    if (absolute) {
        out[position] = 0;
        position++;
    } else {
        if (!parser->has_origin || position + parser->zone.apex_length > DNS_MAX_NAME_SIZE) {
            return -1;
        }
        memcpy(out + position, parser->zone.apex, parser->zone.apex_length);
        position += parser->zone.apex_length;
    }
    *out_length = position;
    return 0;
}

static int is_number(const char *text) {
    if (text[0] == '\0') {
        return 0;
    }
    for (size_t i = 0; text[i] != '\0'; ++i) {
        if (text[i] < '0' || text[i] > '9') {
            return 0;
        }
    }
    return 1;
}

// Decimal number 0..max without a sign or a unit. Returns 0 or -1
static int parse_number(const char *text, uint32_t max, uint32_t *value) {
    uint64_t result = 0;

    if (!is_number(text)) {
        return -1;
    }
    for (size_t i = 0; text[i] != '\0'; ++i) {
        result = result * 10 + (uint64_t)(text[i] - '0');
        if (result > max) {
            return -1;
        }
    }
    *value = (uint32_t)result;
    return 0;
}

// Big-endian conversion taken from the internet
static void write_u16(uint8_t *out, uint32_t value) {
    out[0] = (uint8_t)(value >> 8);
    out[1] = (uint8_t)(value & 0xFF);
}

static void write_u32(uint8_t *out, uint32_t value) {
    write_u16(out, value >> 16);
    write_u16(out + 2, value & 0xFFFF);
}

static int is_supported_type(int type) {
    if (type == DNS_TYPE_SOA || type == DNS_TYPE_NS || type == DNS_TYPE_A || type == DNS_TYPE_AAAA
        || type == DNS_TYPE_CNAME || type == DNS_TYPE_MX) {
        return 1;
    }
    return 0;
}

// RDATA of a supported type -> wire format (out has MAX_RDATA_SIZE octets). Returns 0 or -1
static int parse_rdata(const Zone_parser *parser, int type, char **fields, size_t field_count,
                       uint8_t *out, size_t *out_length) {
    size_t name_length;
    uint32_t number;

    switch (type) {
        case DNS_TYPE_A:
            if (field_count != 1 || inet_pton(AF_INET, fields[0], out) != 1) {
                return -1;
            }
            *out_length = 4;
            return 0;
        case DNS_TYPE_AAAA:
            // a zone index ("fe80::1%en0") is not an address; some inet_pton() accept it
            if (field_count != 1 || strchr(fields[0], '%') != NULL || inet_pton(AF_INET6, fields[0], out) != 1) {
                return -1;
            }
            *out_length = 16;
            return 0;
        case DNS_TYPE_NS:
        case DNS_TYPE_CNAME:
            if (field_count != 1) {
                return -1;
            }
            return parse_name(parser, fields[0], out, out_length);
        case DNS_TYPE_MX: // preference exchange
            if (field_count != 2 || parse_number(fields[0], 65535, &number) != 0
                || parse_name(parser, fields[1], out + 2, &name_length) != 0) {
                return -1;
            }
            write_u16(out, number);
            *out_length = 2 + name_length;
            return 0;
        case DNS_TYPE_SOA: { // mname rname serial refresh retry expire minimum
            size_t position;
            if (field_count != 7 || parse_name(parser, fields[0], out, &position) != 0
                || parse_name(parser, fields[1], out + position, &name_length) != 0) {
                return -1;
            }
            position += name_length;
            for (size_t i = 2; i < 7; ++i) {
                uint32_t max = MAX_COUNTER;
                if (i == 6) {
                    max = MAX_TTL; // minimum is a TTL (RFC 2308)
                }
                if (parse_number(fields[i], max, &number) != 0) {
                    return -1;
                }
                write_u32(out + position, number);
                position += 4;
            }
            *out_length = position;
            return 0;
        }
        default:
            return -1;
    }
}

// Adds a record to its owner (and the owner's ancestors as empty names). A skipped record
// only marks the owner as existing. Returns 0, LOAD_ERROR or LOAD_NO_MEMORY
static int add_record(Zone_parser *parser, const uint8_t *owner, size_t owner_length, int type, uint32_t ttl,
                      const uint8_t *data, size_t data_length, int skipped) {
    Zone *zone = &parser->zone;

    // Ancestors first: an insertion may move the nodes, the owner's node is used right after its own
    size_t position = 0;
    while (owner_length - position > zone->apex_length) {
        position += 1 + owner[position];
        if (get_node(zone, owner + position, owner_length - position) == NULL) {
            return LOAD_NO_MEMORY;
        }
    }
    Zone_node *node = get_node(zone, owner, owner_length);
    if (node == NULL) {
        return LOAD_NO_MEMORY;
    }

    int has_cname = 0;
    for (size_t i = 0; i < node->record_count; ++i) {
        Zone_record *record = &node->records[i];
        if (record->type == DNS_TYPE_CNAME) {
            has_cname = 1;
        }
        if (skipped || record->type != type) {
            continue;
        }
        if (record->ttl != ttl) {
            return parse_error(parser, "records of one type at one owner must have the same TTL (RFC 2181)");
        }
        if (record->data_length == data_length && memcmp(record->data, data, data_length) == 0) {
            return 0; // the same record again
        }
    }
    if (has_cname || (type == DNS_TYPE_CNAME && (node->record_count > 0 || node->has_skipped))) {
        return parse_error(parser, "a CNAME owner cannot have other records");
    }
    if (skipped) {
        node->has_skipped = 1;
        return 0;
    }

    if (node->record_count == node->record_capacity) {
        size_t new_capacity = 4;
        if (node->record_capacity > 0) {
            new_capacity = node->record_capacity * 2;
        }
        Zone_record *new_records = realloc(node->records, new_capacity * sizeof(*new_records));
        if (new_records == NULL) {
            return LOAD_NO_MEMORY;
        }
        node->records = new_records;
        node->record_capacity = new_capacity;
    }
    Zone_record *record = &node->records[node->record_count];
    record->data = malloc(data_length);
    if (record->data == NULL) {
        return LOAD_NO_MEMORY;
    }
    memcpy(record->data, data, data_length);
    record->data_length = (uint16_t)data_length;
    record->type = (uint16_t)type;
    record->ttl = ttl;
    node->record_count++;
    return 0;
}

static int parse_directive(Zone_parser *parser, char **tokens, size_t token_count) {
    if (strcasecmp(tokens[0], "$ORIGIN") == 0) {
        if (token_count != 2 || tokens[1][strlen(tokens[1]) - 1] != '.') {
            return parse_error(parser, "$ORIGIN needs one absolute name");
        }
        const char *name = tokens[1];
        if (parser->has_origin || parser->has_records) {
            return parse_error(parser, "$ORIGIN may appear only once, before the first record");
        }
        if (parse_name(parser, name, parser->zone.apex, &parser->zone.apex_length) != 0) {
            return parse_error(parser, "invalid domain name '%s'", name);
        }
        parser->has_origin = 1;
        return 0;
    }
    if (strcasecmp(tokens[0], "$TTL") == 0) {
        if (token_count != 2 || parse_number(tokens[1], MAX_TTL, &parser->default_ttl) != 0) {
            return parse_error(parser, "$TTL needs one number 0..2147483647");
        }
        parser->has_default_ttl = 1;
        return 0;
    }
    return parse_error(parser, "unsupported directive '%s'", tokens[0]);
}

// [owner] [ttl] [IN] type rdata
static int parse_record(Zone_parser *parser, char **tokens, size_t token_count, int has_owner, int too_many_tokens) {
    uint8_t owner[DNS_MAX_NAME_SIZE];
    size_t owner_length;
    uint8_t data[MAX_RDATA_SIZE];
    size_t data_length;
    const char *owner_text = NULL;
    size_t index = 0;
    uint32_t ttl = 0;
    int has_ttl = 0;

    if (has_owner) {
        owner_text = tokens[0];
        index = 1;
    } else if (!parser->has_previous_owner) {
        return parse_error(parser, "the first record has no owner");
    }
    if (index < token_count && is_number(tokens[index])) {
        if (parse_number(tokens[index], MAX_TTL, &ttl) != 0) {
            return parse_error(parser, "TTL '%s' is out of range 0..2147483647", tokens[index]);
        }
        has_ttl = 1;
        index++;
    }
    if (index < token_count && strcasecmp(tokens[index], "IN") == 0) {
        index++;
    }
    if (index >= token_count) {
        return parse_error(parser, "missing record type");
    }
    int type = dns_type_from_text(tokens[index]);
    if (type < 0) {
        return parse_error(parser, "unknown record type '%s'", tokens[index]);
    }
    index++;

    // Without $ORIGIN the first record is the SOA and its absolute owner becomes the origin
    if (!parser->has_origin) {
        if (type != DNS_TYPE_SOA || owner_text == NULL || owner_text[strlen(owner_text) - 1] != '.') {
            return parse_error(parser, "without $ORIGIN the first record must be the SOA with an absolute owner");
        }
        if (parse_name(parser, owner_text, parser->zone.apex, &parser->zone.apex_length) != 0) {
            return parse_error(parser, "invalid domain name '%s'", owner_text);
        }
        parser->has_origin = 1;
    }

    if (owner_text != NULL) {
        if (parse_name(parser, owner_text, owner, &owner_length) != 0) {
            return parse_error(parser, "invalid domain name '%s'", owner_text);
        }
        if (!name_is_below(owner, owner_length, parser->zone.apex, parser->zone.apex_length)) {
            return parse_error(parser, "owner '%s' is outside the zone", owner_text);
        }
        memcpy(parser->previous_owner, owner, owner_length);
        parser->previous_owner_length = owner_length;
        parser->has_previous_owner = 1;
    } else {
        memcpy(owner, parser->previous_owner, parser->previous_owner_length);
        owner_length = parser->previous_owner_length;
    }
    parser->has_records = 1;

    if (!has_ttl) {
        if (!parser->has_default_ttl) {
            return parse_error(parser, "record without TTL and no $TTL before it");
        }
        ttl = parser->default_ttl;
    }

    if (!is_supported_type(type)) {
        // the data of an unsupported type is not checked, the owner still exists
        int result = add_record(parser, owner, owner_length, type, ttl, NULL, 0, 1);
        if (result == 0) {
            fprintf(stderr, "%s:%zu: warning: unsupported type %s, record skipped\n",
                    parser->path, parser->line_number, dns_type_text((uint16_t)type));
        }
        return result;
    }
    if (too_many_tokens
        || parse_rdata(parser, type, tokens + index, token_count - index, data, &data_length) != 0) {
        return parse_error(parser, "malformed %s data", dns_type_text((uint16_t)type));
    }

    if (type == DNS_TYPE_SOA) {
        parser->soa_count++;
        if (parser->soa_count > 1) {
            return parse_error(parser, "more than one SOA record");
        }
        if (!names_equal(owner, owner_length, parser->zone.apex, parser->zone.apex_length)) {
            return parse_error(parser, "the SOA owner is not the zone origin");
        }
        parser->soa_line = parser->line_number;
    }
    return add_record(parser, owner, owner_length, type, ttl, data, data_length, 0);
}

static int parse_line(Zone_parser *parser, char *line) {
    char *tokens[MAX_TOKENS];
    size_t token_count = 0;
    int too_many_tokens = 0;
    // a line starting with whitespace repeats the previous owner
    int has_owner = 1;
    if (line[0] == ' ' || line[0] == '\t') {
        has_owner = 0;
    }

    char *comment = strchr(line, ';');
    if (comment != NULL) {
        *comment = '\0';
    }
    char *save_position = NULL;
    for (char *token = strtok_r(line, WHITESPACE, &save_position); token != NULL;
         token = strtok_r(NULL, WHITESPACE, &save_position)) {
        if (token_count == MAX_TOKENS) {
            too_many_tokens = 1; // only the data of an unsupported type may be this long
            break;
        }
        tokens[token_count] = token;
        token_count++;
    }
    if (token_count == 0) {
        return 0; // blank line or only a comment
    }
    if (has_owner && tokens[0][0] == '$') {
        return parse_directive(parser, tokens, token_count);
    }
    return parse_record(parser, tokens, token_count, has_owner, too_many_tokens);
}

static int add_zone(Zone_set *set, Zone_parser *parser) {
    for (size_t i = 0; i < set->count; ++i) {
        if (names_equal(set->zones[i].apex, set->zones[i].apex_length, parser->zone.apex, parser->zone.apex_length)) {
            char apex_text[DNS_MAX_NAME_SIZE + 1];
            name_to_text(parser->zone.apex, apex_text);
            parser->line_number = parser->soa_line;
            return parse_error(parser, "zone '%s' is already loaded from another file", apex_text);
        }
    }
    Zone *new_zones = realloc(set->zones, (set->count + 1) * sizeof(*new_zones));
    if (new_zones == NULL) {
        return LOAD_NO_MEMORY;
    }
    set->zones = new_zones;
    set->zones[set->count] = parser->zone;
    set->count++;
    return 0;
}

void zone_set_init(Zone_set *set) {
    memset(set, 0, sizeof(*set));
}

int zone_load(Zone_set *set, const char *path) {
    Zone_parser parser;
    char *line = NULL;
    size_t line_capacity = 0;
    ssize_t line_length;
    int result = 0;

    memset(&parser, 0, sizeof(parser));
    parser.path = path;
    if (check_input_file(path) != 0) {
        return EX_CONFIG;
    }
    FILE *file = fopen(path, "r");
    if (file == NULL) {
        fprintf(stderr, "%s:0: cannot open file: %s\n", path, strerror(errno));
        return EX_CONFIG;
    }

    while (result == 0 && (line_length = getline(&line, &line_capacity, file)) != -1) {
        parser.line_number++;
        if (strlen(line) != (size_t)line_length) {
            // a NUL byte would silently end the line for the string functions
            result = parse_error(&parser, "invalid character (NUL byte)");
            break;
        }
        result = parse_line(&parser, line);
    }
    if (result == 0 && ferror(file)) {
        result = parse_error(&parser, "cannot read file: %s", strerror(errno));
    }
    if (result == 0 && parser.soa_count == 0) {
        result = parse_error(&parser, "no SOA record");
    }
    if (result == 0) {
        result = add_zone(set, &parser);
    }
    free(line);
    fclose(file);

    if (result == 0) {
        return 0;
    }
    free_zone(&parser.zone);
    if (result == LOAD_NO_MEMORY) {
        fprintf(stderr, "%s:%zu: out of memory\n", path, parser.line_number);
        return EX_OSERR;
    }
    return EX_CONFIG;
}

const Zone *zone_set_find(const Zone_set *set, const uint8_t *name, size_t name_length) {
    const Zone *best = NULL;

    // nested zones: the longest apex wins
    for (size_t i = 0; i < set->count; ++i) {
        const Zone *zone = &set->zones[i];
        if (name_is_below(name, name_length, zone->apex, zone->apex_length)
            && (best == NULL || zone->apex_length > best->apex_length)) {
            best = zone;
        }
    }
    return best;
}

void zone_set_free(Zone_set *set) {
    for (size_t i = 0; i < set->count; ++i) {
        free_zone(&set->zones[i]);
    }
    free(set->zones);
    zone_set_init(set);
}
