#ifndef SIGNALS_H
#define SIGNALS_H

// Stop signals (SIGINT, SIGTERM) delivered to the main loop by the self-pipe trick:
// the handler writes one byte into a pipe whose read end is watched by the event loop,
// so a signal wakes the loop immediately and cannot be missed between a check and poll()

// Creates the pipe and installs the handlers. Returns 0 on success, -1 on failure
int signals_init(void);

// Read end of the pipe, to be watched for POLLIN
int signals_fd(void);

// 1 after SIGINT or SIGTERM was received, 0 otherwise
int signals_stop_requested(void);

// Reads all pending bytes from the pipe
void signals_drain(void);

// Closes the pipe (handlers stay installed, they ignore a closed pipe)
void signals_cleanup(void);

#endif
