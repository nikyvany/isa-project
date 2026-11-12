#ifndef LOG_H
#define LOG_H

#include "client.h"
#include "dns.h"
#include "process.h"

#define LOG_NO_RCODE -1 // dropped messages: no response, "-" in the log

// Writes one query log line on stdout for a message whose response was sent or that was dropped:
// <timestamp> <client> <qname> <qtype> <verdict> <rcode>
// query may be NULL; qname and qtype are "-" unless its question was parsed
void log_message(const Client *client, const Dns_query *query, Verdict verdict, int rcode);

#endif
