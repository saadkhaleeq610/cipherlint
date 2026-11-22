// A small, correct program: CipherLint must report nothing in any mode.
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "stats.h"

static int parse_count(const char* text, int fallback) {
    if (text == NULL || text[0] == '\0') {
        return fallback;
    }
    int value = atoi(text);
    if (value <= 0 || value > 1000) {
        return fallback;
    }
    return value;
}

int main(int argc, char** argv) {
    const int count = parse_count(argc > 1 ? argv[1] : NULL, 5);
    int* values = (int*)calloc((size_t)count, sizeof(int));
    if (values == NULL) {
        fprintf(stderr, "out of memory\n");
        return EXIT_FAILURE;
    }
    for (int i = 0; i < count; i++) {
        values[i] = i * i;
    }
    printf("sum = %d\n", sum_values(values, count));

    char label[32];
    snprintf(label, sizeof(label), "%s", "squares");
    const size_t length = strlen(label);
    for (size_t i = 0; i < length; i++) {
        putchar(label[i]);
    }
    putchar('\n');

    std::vector<std::string> words;
    words.push_back("alpha");
    words.push_back("beta");
    printf("longest = %zu\n", longest_word(words));

    FILE* out = fopen("clean_output.txt", "w");
    if (out != NULL) {
        fprintf(out, "%s %d\n", label, count);
        fclose(out);
    }
    free(values);
    return EXIT_SUCCESS;
}
