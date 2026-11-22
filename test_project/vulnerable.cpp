// vulnerable.cpp -- deliberately insecure demo code for CipherLint.
// Lines tagged "@expect <mode>:<CWE or rule>" are checked by the test suite.
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "vulnerable.h"

static const char* admin_password = "hunter2";  // @expect security:CWE-798

int check_login(const char* user, const char* pass) {
    if (strcmp(pass, admin_password) == 0) {
        return 1;
    }
    return strcmp(user, "root") == 0 && strcmp(pass, "letmein99") == 0;  // @expect security:CWE-798
}

void greet_user(void) {
    char name[16];
    printf("Name: ");
    gets(name);  // @expect security:CWE-120
    char greeting[32];
    strcpy(greeting, "Hello, ");
    strcat(greeting, name);  // @expect security:CWE-120
    printf(greeting);  // @expect security:CWE-134
    printf("\n");
}

void copy_title(const char* input) {
    char title[8];
    strcpy(title, input);  // @expect security:CWE-120
    printf("title: %s\n", title);
}

int* make_table(int count) {
    int* table = (int*)malloc(count * sizeof(int));  // @expect security:CWE-190
    table[0] = count;  // @expect security:CWE-476
    return table;
}

void open_report(const char* name) {
    char path[128];
    snprintf(path, sizeof(path), "reports/%s", name);
    FILE* report = fopen(path, "r");  // @expect security:CWE-22
    if (report != NULL) {
        fclose(report);
    }
}

void summarize(const char* text) {
    char* copy = (char*)malloc(256);  // @expect security:CWE-401
    strncpy(copy, text, 255);  // @expect security:CWE-476
    copy[255] = '\0';
    printf("summary: %s\n", copy);
}

double average_scaled(const double* values, int n, double scale, double offset) {
    double total = 0.0;
    for (int i = 0; i < n; i++) {
        double factor = scale * offset;  // @expect optimize:P02
        total += values[i] * factor;
    }
    return total / n;
}

int count_spaces(const char* s) {
    int count = 0;
    for (size_t i = 0; i < strlen(s); i++) {  // @expect optimize:P01
        if (s[i] == ' ') count++;  // @expect strict:S06
    }
    return count;
}

size_t total_length(std::vector<std::string> names) {  // @expect optimize:P05
    size_t total = 0;
    for (const std::string& n : names) {
        total += n.size();
    }
    return total;
}

int classify(int x) {  // @expect strict:S04
    if (x > 0) {
        return 1;
    } else if (x < 0) {
        return -1;
    }
}

static int legacy_checksum(const char* data) {  // @expect optimize:P04
    int sum = 0;
    while (*data) {
        sum += *data++;
    }
    return sum;
}
