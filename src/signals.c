#include <string.h>
#include <errno.h>
#include <signal.h> // For signal handling
#include <fcntl.h>  // For fcntl, O_NONBLOCK
#include <unistd.h> // For pipe, read, write, close

#include "signals.h"

// The handler can only touch these variables: they are global because a signal handler
// receives no user data
static volatile sig_atomic_t stop_requested = 0;
static int pipe_read_fd = -1;
static volatile sig_atomic_t pipe_write_fd = -1;

static void handle_stop_signal(int signal_number) {
    int saved_errno = errno; // the handler must not change errno of the interrupted code
    (void)signal_number;

    stop_requested = 1;
    if (pipe_write_fd != -1) {
        // write() is async-signal-safe; if the pipe is full the loop is already woken up
        ssize_t ignored = write(pipe_write_fd, "x", 1); // write a single byte to wake up the loop
        (void)ignored;
    }
    errno = saved_errno;
}

static int set_nonblocking_cloexec(int fd) { // returns 0 on success, -1 on failure
    int flags = fcntl(fd, F_GETFL);
    if (flags == -1 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) == -1) {
        return -1;
    }
    if (fcntl(fd, F_SETFD, FD_CLOEXEC) == -1) {
        return -1;
    }
    return 0;
}

int signals_init(void) {
    int pipe_fds[2];
    struct sigaction action;

    if (pipe(pipe_fds) != 0) {
        return -1;
    }
    if (set_nonblocking_cloexec(pipe_fds[0]) != 0 || set_nonblocking_cloexec(pipe_fds[1]) != 0) {
        close(pipe_fds[0]);
        close(pipe_fds[1]);
        return -1;
    }
    pipe_read_fd = pipe_fds[0];
    pipe_write_fd = pipe_fds[1];

    memset(&action, 0, sizeof(action));
    action.sa_handler = handle_stop_signal;
    sigemptyset(&action.sa_mask);
    action.sa_flags = SA_RESTART; // the pipe wakes the loop, other system calls may be restarted

    if (sigaction(SIGINT, &action, NULL) != 0 || sigaction(SIGTERM, &action, NULL) != 0) {
        signals_cleanup();
        return -1;
    }
    return 0;
}

int signals_fd(void) {
    return pipe_read_fd;
}

int signals_stop_requested(void) {
    return stop_requested;
}

void signals_drain(void) {
    char buffer[64];

    if (pipe_read_fd == -1) {
        return;
    }
    while (read(pipe_read_fd, buffer, sizeof(buffer)) > 0) { // while there is data to read, keep reading
        // discard, the content carries no information
    }
}

void signals_cleanup(void) {
    int write_fd = pipe_write_fd;

    pipe_write_fd = -1; // first stop the handler from writing, then close
    if (write_fd != -1) {
        close(write_fd);
    }
    if (pipe_read_fd != -1) {
        close(pipe_read_fd);
        pipe_read_fd = -1;
    }
}
