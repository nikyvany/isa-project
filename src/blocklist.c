#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

#include "blocklist.h"
#include "cli.h"
#include "dns.h"
#include "exit_codes.h"

#define MAX_NAME_LENGTH 253   // characters without the trailing dot
#define MAX_LABEL_LENGTH 63
#define MAX_LABELS 127
#define INITIAL_SLOT_COUNT 1024
#define WHITESPACE " \t\r\v\f\n"

// hosts(5) header names found in published lists, they are not entries
static const char *ignored_names[] = {
    "localhost", "localhost.localdomain", "local", "broadcasthost", "ip6-localhost", "ip6-loopback",
    "ip6-localnet", "ip6-mcastprefix", "ip6-allnodes", "ip6-allrouters", "ip6-allhosts",
};

static char ascii_lower(char character) {
    if (character >= 'A' && character <= 'Z') {
        return (char)(character - 'A' + 'a');
    }
    return character;
}

// FNV-1a: simple and fast, good enough for domain names
static uint32_t hash_name(const char *name, size_t length) {
    uint32_t hash = 2166136261u;

    for (size_t i = 0; i < length; ++i) {
        hash ^= (uint8_t)name[i];
        hash *= 16777619u;
    }
    return hash;
}

void blocklist_init(Blocklist *blocklist) {
    memset(blocklist, 0, sizeof(*blocklist));
}

// Slot holding the name, or the empty slot where it belongs
static Blocklist_slot *find_slot(const Blocklist *blocklist, const char *name, size_t length, uint32_t hash) {
    size_t mask = blocklist->slot_count - 1;
    size_t index = hash & mask;

    while (1) {
        Blocklist_slot *slot = &blocklist->slots[index];
        if (slot->name_offset == 0) {
            return slot;
        }
        if (slot->hash == hash && slot->name_length == length
            && memcmp(blocklist->names + slot->name_offset, name, length) == 0) {
            return slot;
        }
        index = (index + 1) & mask; // linear probing - the table is at most half full, so it will find an empty slot
    }
}

static int grow_slots(Blocklist *blocklist) { // returns 0 on success
    size_t new_count = INITIAL_SLOT_COUNT;
    if (blocklist->slot_count > 0) {
        new_count = blocklist->slot_count * 2;
    }
    Blocklist_slot *new_slots = calloc(new_count, sizeof(*new_slots));
    if (new_slots == NULL) {
        return -1;
    }

    Blocklist_slot *old_slots = blocklist->slots;
    size_t old_count = blocklist->slot_count;
    blocklist->slots = new_slots;
    blocklist->slot_count = new_count;
    for (size_t i = 0; i < old_count; ++i) {
        if (old_slots[i].name_offset != 0) {
            const char *name = blocklist->names + old_slots[i].name_offset;
            *find_slot(blocklist, name, old_slots[i].name_length, old_slots[i].hash) = old_slots[i];
        }
    }
    free(old_slots);
    return 0;
}

static int add_name(Blocklist *blocklist, const char *name, size_t length) { // returns 0 on success
    // Keep the table at most half full, so probing stays short
    if ((blocklist->entry_count + 1) * 2 > blocklist->slot_count && grow_slots(blocklist) != 0) {
        return -1;
    }
    uint32_t hash = hash_name(name, length);
    Blocklist_slot *slot = find_slot(blocklist, name, length, hash);
    if (slot->name_offset != 0) {
        return 0; // duplicate entry
    }

    // Offset 0 marks an empty slot, so the first name is stored from offset 1
    if (blocklist->names_length == 0) {
        blocklist->names_length = 1;
    }
    if (blocklist->names_length + length + 1 > blocklist->names_capacity) {
        size_t new_capacity = blocklist->names_capacity * 2 + length + 1 + 4096;
        char *new_names = realloc(blocklist->names, new_capacity);
        if (new_names == NULL) {
            return -1;
        }
        blocklist->names = new_names;
        blocklist->names_capacity = new_capacity;
    }
    memcpy(blocklist->names + blocklist->names_length, name, length);
    blocklist->names[blocklist->names_length + length] = '\0';

    slot->name_offset = blocklist->names_length;
    slot->name_length = (uint16_t)length;
    slot->hash = hash;
    blocklist->names_length += length + 1;
    blocklist->entry_count++;
    return 0;
}

static int is_name_character(char character) {
    if ((character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z')
        || (character >= '0' && character <= '9') || character == '-' || character == '_') {
        return 1;
    }
    return 0;
}

// An IPv4 address of a hosts(5) line ("0.0.0.0"): digits and dots only, at least one digit
// (a lone "." is not a name of digits, it is an invalid name)
static int only_digits_and_dots(const char *token) {
    int has_digit = 0;

    for (size_t i = 0; token[i] != '\0'; ++i) {
        if (token[i] >= '0' && token[i] <= '9') {
            has_digit = 1;
        } else if (token[i] != '.') {
            return 0;
        }
    }
    return has_digit;
}

// 1..127 labels of 1..63 letters, digits, '-' or '_', at most 253 characters (length without
// the optional trailing dot). Returns 1 if valid
static int valid_name(const char *token, size_t length) {
    size_t label_length = 0;
    size_t label_count = 0;

    if (length == 0 || length > MAX_NAME_LENGTH) {
        return 0;
    }
    for (size_t i = 0; i <= length; ++i) {
        if (i == length || token[i] == '.') {
            if (label_length == 0 || label_length > MAX_LABEL_LENGTH) {
                return 0; // empty label ("a..b", ".a") or too long
            }
            label_count++;
            label_length = 0;
            continue;
        }
        if (!is_name_character(token[i])) {
            return 0;
        }
        label_length++;
    }
    if (label_count > MAX_LABELS) {
        return 0;
    }
    return 1;
}

static int is_ignored_name(const char *name) {
    for (size_t i = 0; i < sizeof(ignored_names) / sizeof(ignored_names[0]); ++i) {
        if (strcmp(name, ignored_names[i]) == 0) {
            return 1;
        }
    }
    return 0;
}

// Handles one token of a line. Returns 0, or -1 if it is not a valid domain name
static int add_token(Blocklist *blocklist, char *token, int first_token) {
    size_t length = strlen(token);

    if (first_token && strchr(token, ':') != NULL) {
        return 0; // IPv6 address of a hosts(5) line, not checked further
    }
    if (only_digits_and_dots(token)) {
        return 0; // IPv4 address of a hosts(5) line
    }
    if (length > 0 && token[length - 1] == '.') {
        length--; // optional trailing dot
    }
    if (!valid_name(token, length)) {
        return -1;
    }

    token[length] = '\0';
    for (size_t i = 0; i < length; ++i) {
        token[i] = ascii_lower(token[i]);
    }
    if (is_ignored_name(token)) {
        return 0;
    }
    if (add_name(blocklist, token, length) != 0) {
        return -2;
    }
    return 0;
}

int blocklist_load(Blocklist *blocklist, const char *path) {
    char *line = NULL;
    size_t line_capacity = 0;
    size_t line_number = 0;
    int result = 0;

    if (check_input_file(path) != 0) {
        return EX_CONFIG;
    }
    FILE *file = fopen(path, "r");
    if (file == NULL) {
        fprintf(stderr, "%s:0: cannot open file: %s\n", path, strerror(errno));
        return EX_CONFIG;
    }

    ssize_t line_length;
    while (result == 0 && (line_length = getline(&line, &line_capacity, file)) != -1) {
        line_number++;
        if (strlen(line) != (size_t)line_length) {
            // a NUL byte would silently end the line for the string functions below
            fprintf(stderr, "%s:%zu: invalid character (NUL byte)\n", path, line_number);
            result = EX_CONFIG;
            break;
        }
        char *comment = strchr(line, '#');
        if (comment != NULL) {
            *comment = '\0'; // the line is cut at the first '#', even inside a token
        }

        int first_token = 1;
        char *save_position = NULL;
        for (char *token = strtok_r(line, WHITESPACE, &save_position); token != NULL;
             token = strtok_r(NULL, WHITESPACE, &save_position)) {
            // the original token is needed for the message, add_token() lowers it in place
            char original[MAX_NAME_LENGTH + 2];
            snprintf(original, sizeof(original), "%s", token);
            int token_result = add_token(blocklist, token, first_token);
            if (token_result == -1) {
                fprintf(stderr, "%s:%zu: invalid domain name '%s'\n", path, line_number, original);
                result = EX_CONFIG;
                break;
            }
            if (token_result == -2) {
                fprintf(stderr, "%s:%zu: out of memory\n", path, line_number);
                result = EX_OSERR;
                break;
            }
            first_token = 0;
        }
    }
    if (result == 0 && ferror(file)) {
        fprintf(stderr, "%s:%zu: cannot read file: %s\n", path, line_number, strerror(errno));
        result = EX_CONFIG;
    }

    free(line);
    fclose(file);
    return result;
}

int blocklist_matches(const Blocklist *blocklist, const uint8_t *qname) {
    char text[DNS_MAX_NAME_SIZE];  // labels and dots of a valid QNAME take at most 253 characters
    size_t label_offsets[MAX_LABELS + 1];
    size_t label_count = 0;
    size_t text_length = 0;
    size_t first_candidate = 0;  // labels before it contain characters no entry can have
    size_t position = 0;

    if (blocklist->entry_count == 0) {
        return 0;
    }

    // Wire labels -> "label.label.label" in lower case, remembering where each label starts
    while (qname[position] != 0 && label_count <= MAX_LABELS) {
        uint8_t label_length = qname[position];
        if (label_count > 0) {
            text[text_length] = '.';
            text_length++;
        }
        label_offsets[label_count] = text_length;
        label_count++;
        for (size_t i = 0; i < label_length; ++i) {
            char character = (char)qname[position + 1 + i];
            if (!is_name_character(character)) {
                // e.g. a dot inside a label: this label, and any name containing it, cannot
                // match an entry; checking whole labels avoids treating it as a boundary
                first_candidate = label_count;
            }
            text[text_length] = ascii_lower(character);
            text_length++;
        }
        position += 1 + label_length;
    }

    // The name itself and every ancestor: "a.ads.example.com", "ads.example.com", ...
    for (size_t i = first_candidate; i < label_count; ++i) {
        const char *candidate = text + label_offsets[i];
        size_t length = text_length - label_offsets[i];
        if (length > MAX_NAME_LENGTH) {
            continue;
        }
        if (find_slot(blocklist, candidate, length, hash_name(candidate, length))->name_offset != 0) {
            return 1;
        }
    }
    return 0;
}

void blocklist_free(Blocklist *blocklist) {
    free(blocklist->names);
    free(blocklist->slots);
    blocklist_init(blocklist);
}
