#ifndef EXIT_CODES_H
#define EXIT_CODES_H

// Exit codes, values taken from sysexits.h (BSD)
// Defined here so the program does not depend on the non-standard <sysexits.h> header
#define EX_USAGE 64       // invalid command-line usage
#define EX_UNAVAILABLE 69 // a socket cannot be bound
#define EX_OSERR 71       // operating system error (out of memory, poll failure, ...)
#define EX_CONFIG 78      // invalid or unreadable zone file / blocklist

#endif
