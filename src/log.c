#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>

#include "log.h"

#define LOG_LINE_SIZE 1200    // the name takes at most DNS_NAME_TEXT_SIZE, the other fields < 120
#define TIMESTAMP_SIZE 32
#define CLIENT_TEXT_SIZE (INET6_ADDRSTRLEN + 10) // "[" address "]:" port

typedef struct {
    int value;
    const char *text;   // text form used in the log, e.g. "AAAA, MX, SOA"
} Dns_record_type;

// IANA "Resource Record (RR) TYPEs" registry; other values are printed as TYPE<n> (RFC 3597).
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

// IANA "DNS RCODEs" registry, the 4-bit header values; 12..15 are unassigned (RCODE<n>)
static const char *rcode_names[] = {
    "NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED", "YXDOMAIN", "YXRRSET",
    "NXRRSET", "NOTAUTH", "NOTZONE", "DSOTYPENI",
};

static const char *verdict_name(Verdict verdict) {
    switch (verdict) {
        case VERDICT_LOCAL:
            return "local";
        case VERDICT_BLOCKED:
            return "blocked";
        case VERDICT_FORWARDED:
            return "forwarded";
        case VERDICT_INVALID:
            return "invalid";
        default:
            return "dropped";
    }
}

static void format_type(uint16_t type, char *out, size_t out_size) {
    for (size_t i = 0; i < sizeof(dns_record_types) / sizeof(dns_record_types[0]); ++i) {
        if (dns_record_types[i].value == type) {
            snprintf(out, out_size, "%s", dns_record_types[i].text);
            return;
        }
    }
    snprintf(out, out_size, "TYPE%u", (unsigned int)type);
}

static void format_rcode(int rcode, char *out, size_t out_size) {
    if (rcode == LOG_NO_RCODE) {
        snprintf(out, out_size, "-");
    } else if (rcode >= 0 && (size_t)rcode < sizeof(rcode_names) / sizeof(rcode_names[0])) {
        snprintf(out, out_size, "%s", rcode_names[rcode]);
    } else {
        snprintf(out, out_size, "RCODE%d", rcode);
    }
}

// RFC 3339 local time with seconds and a numeric offset, e.g. 2026-09-14T10:15:30+02:00
static void format_timestamp(char *out, size_t out_size) {
    time_t now = time(NULL);
    struct tm local;
    char offset[8];

    localtime_r(&now, &local);
    strftime(out, out_size, "%Y-%m-%dT%H:%M:%S", &local);
    strftime(offset, sizeof(offset), "%z", &local); // "+0200", RFC 3339 needs "+02:00"
    size_t length = strlen(out);
    snprintf(out + length, out_size - length, "%.3s:%.2s", offset, offset + 3);
}

// "192.168.1.10:53412" or "[fd00::10]:53412" (inet_ntop gives the RFC 5952 form, no %zone);
// an IPv4-mapped IPv6 address (::ffff:a.b.c.d) is printed as IPv4
static void format_client(const Client *client, char *out, size_t out_size) {
    char address[INET6_ADDRSTRLEN];

    if (client->address.ss_family == AF_INET6) {
        const struct sockaddr_in6 *ipv6 = (const struct sockaddr_in6 *)&client->address;
        unsigned int port = ntohs(ipv6->sin6_port);
        if (IN6_IS_ADDR_V4MAPPED(&ipv6->sin6_addr)) {
            inet_ntop(AF_INET, &ipv6->sin6_addr.s6_addr[12], address, sizeof(address));
            snprintf(out, out_size, "%s:%u", address, port);
        } else {
            inet_ntop(AF_INET6, &ipv6->sin6_addr, address, sizeof(address));
            snprintf(out, out_size, "[%s]:%u", address, port);
        }
        return;
    }
    const struct sockaddr_in *ipv4 = (const struct sockaddr_in *)&client->address;
    inet_ntop(AF_INET, &ipv4->sin_addr, address, sizeof(address));
    snprintf(out, out_size, "%s:%u", address, (unsigned int)ntohs(ipv4->sin_port));
}

// The whole line in one write() without stdio buffering. The write blocks if nobody reads
// stdout: a lost line would be an error as well
static void write_line(const char *line, size_t length) {
    size_t written = 0;

    while (written < length) {
        ssize_t result = write(STDOUT_FILENO, line + written, length - written);
        if (result < 0) {
            if (errno == EINTR) {
                continue;
            }
            return; // stdout closed: nothing more can be done
        }
        written += (size_t)result;
    }
}

void log_message(const Client *client, const Dns_query *query, Verdict verdict, int rcode) {
    char timestamp[TIMESTAMP_SIZE];
    char client_text[CLIENT_TEXT_SIZE];
    char type_text[16];
    char rcode_text[16];
    char line[LOG_LINE_SIZE];
    const char *name = "-";

    format_timestamp(timestamp, sizeof(timestamp));
    format_client(client, client_text, sizeof(client_text));
    format_rcode(rcode, rcode_text, sizeof(rcode_text));
    snprintf(type_text, sizeof(type_text), "-");
    if (query != NULL && query->question_length > 0) {
        name = query->name;
        format_type(query->qtype, type_text, sizeof(type_text));
    }

    int length = snprintf(line, sizeof(line), "%s %s %s %s %s %s\n",
                          timestamp, client_text, name, type_text, verdict_name(verdict), rcode_text);
    if (length < 0) {
        return;
    }
    if ((size_t)length >= sizeof(line)) {
        length = (int)sizeof(line) - 1; // cannot happen with the sizes above
    }
    write_line(line, (size_t)length);
}
