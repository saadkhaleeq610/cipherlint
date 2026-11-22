#ifndef UTIL_H
#define UTIL_H

#include <cstddef>

// Runs a shell command (wraps system()).
int run_cmd(const char* cmd);

// Allocates a zero-terminated buffer of `size` bytes; the caller must free() it.
char* make_buffer(size_t size);

void log_message(const char* msg);

#endif
