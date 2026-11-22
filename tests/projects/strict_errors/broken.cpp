// Code with genuine syntax and semantic errors for --mode strict.
#include <cstdio>

int add(int a, int b) {
    int result = a + b  // @expect strict:S01
    return result;
}

int scale(int x) {
    return x * factor;  // @expect strict:S02
}

int first_positive(const int* v, int n) {
    for (int i = 0; i < n; i++) {
        if (v[i] > 0) {
            return v[i];
            printf("found\n");  // @expect strict:S07
        }
    }
    return -1;
}

int main(void) {
    int total;
    total += add(1, 2);  // @expect strict:S03
    printf("%d %d\n", total, scale(3));
    return first_positive(NULL, 0);
}
