// main.cpp -- entry point of the CipherLint demo project.
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "config.h"
#include "util.h"
#include "vulnerable.h"

int main(int argc, char** argv) {
    char command[64];
    printf("Enter a directory to list: ");
    if (fgets(command, sizeof(command), stdin) == NULL) {
        return 1;
    }
    command[strcspn(command, "\n")] = '\0';
    run_cmd(command);  // @expect security:CWE-78

    char* scratch = make_buffer(128);  // @expect security:CWE-401
    snprintf(scratch, 128, "user=%s", argc > 1 ? argv[1] : "guest");  // @expect security:CWE-476
    log_message(scratch);

    int retries;
    if (retries > 3) {  // @expect strict:S03
        printf("too many retries\n");
    }

    int mode = argc;
    if (mode = 2)  // @expect strict:S05
        printf("mode two\n");

    int spare_counter = 0;  // @expect optimize:P03

    if (check_login(argc > 1 ? argv[1] : "guest", "secret") == 1) {
        printf("welcome, administrator\n");
    }
    greet_user();
    copy_title(argc > 1 ? argv[1] : "untitled");
    int* table = make_table(argc + 4);
    if (table != NULL) {
        printf("table[0] = %d\n", table[0]);
        free(table);
    }
    open_report(argc > 1 ? argv[1] : "summary.txt");
    summarize("CipherLint demo");

    double values[3] = {1.0, 2.0, 3.0};
    printf("average = %f\n", average_scaled(values, 3, 2.0, 0.5));
    printf("spaces = %d\n", count_spaces("a b c"));
    printf("class = %d\n", classify(argc));
    std::vector<std::string> names;
    names.push_back("alice");
    names.push_back("bob");
    printf("total = %zu\n", total_length(names));
    printf("users <= %d, key length %zu\n", MAX_USERS, strlen(API_KEY));
    return 0;
}
