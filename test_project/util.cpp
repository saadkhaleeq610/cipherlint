// util.cpp -- helper functions used across the demo project.
#include "util.h"

#include <cstdio>
#include <cstdlib>

int run_cmd(const char* cmd) {
    return system(cmd);  // @expect security:CWE-78
}

char* make_buffer(size_t size) {
    char* buf = (char*)malloc(size + 1);
    if (buf == NULL) {
        return NULL;
    }
    buf[0] = '\0';
    return buf;
}

void log_message(const char* msg) {
    FILE* log = fopen("cipherlint_demo.log", "a");
    if (!log) {
        return;
    }
    fprintf(log, "%s\n", msg);
    fclose(log);
}
