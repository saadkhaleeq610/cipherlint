#include "stats.h"

int sum_values(const int* values, int count) {
    int total = 0;
    for (int i = 0; i < count; i++) {
        total += values[i];
    }
    return total;
}

size_t longest_word(const std::vector<std::string>& words) {
    size_t best = 0;
    for (const std::string& w : words) {
        if (w.size() > best) {
            best = w.size();
        }
    }
    return best;
}
