// Multi-file program used to check the C++ -> Python back end: the Python
// translation must print exactly what the compiled program prints.
#include <cstdio>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

#include "mathlib.h"

int count_vowels(const char* s);
void reverse(char* s);
void to_upper(char* s);
int caesar_shift(char c, int k);

int total_calls = 0;

void bubble_sort(int a[], int n) {
    for (int i = 0; i < n - 1; i++) {
        int swapped = 0;
        for (int j = 0; j < n - 1 - i; j++) {
            if (a[j] > a[j + 1]) {
                int t = a[j];
                a[j] = a[j + 1];
                a[j + 1] = t;
                swapped = 1;
            }
        }
        if (!swapped) {
            break;
        }
    }
    total_calls++;
}

int binary_search(const int a[], int n, int key) {
    int lo = 0, hi = n - 1;
    while (lo <= hi) {
        int mid = (lo + hi) / 2;
        if (a[mid] == key) {
            return mid;
        } else if (a[mid] < key) {
            lo = mid + 1;
        } else {
            hi = mid - 1;
        }
    }
    return -1;
}

void matrix_demo(void) {
    int m[3][3] = {{1, 2, 3}, {4, 5, 6}, {7, 8, 9}};
    int t[3][3];
    for (int i = 0; i < 3; i++) {
        for (int j = 0; j < 3; j++) {
            t[j][i] = m[i][j] * SCALE;
        }
    }
    int trace = 0;
    for (int k = 0; k < 3; k++) {
        trace += t[k][k];
    }
    printf("transpose row0: %d %d %d, trace=%d\n", t[0][0], t[0][1], t[0][2], trace);
}

const char* shape_name(enum Shape s) {
    switch (s) {
        case CIRCLE:
            return "circle";
        case SQUARE:
            return "square";
        default:
            return "other";
    }
}

int main() {
    printf("gcd(84, 36) = %d\n", gcd(84, 36));
    printf("factorial(10) = %ld\n", factorial(10));
    printf("fib(20) = %d, primes below %d = %d\n", fib(20), 100, count_primes(100));
    printf("power(3, 5) = %d\n", power(3, 5));
    printf("-7 / 2 = %d, -7 %% 2 = %d, 7.0 / 2 = %.2f\n", -7 / 2, -7 % 2, 7.0 / 2);

    int data[MAX_N] = {42, 7, 19, 3, 88, 23, 4, 16};
    int n = 8;
    bubble_sort(data, n);
    printf("sorted:");
    for (int i = 0; i < n; i++) {
        printf(" %d", data[i]);
    }
    printf("\nindex of 23 = %d, index of 5 = %d\n", binary_search(data, n, 23), binary_search(data, n, 5));

    char word[32];
    strcpy(word, "Compiler");
    reverse(word);
    printf("reversed: %s (%d chars, %d vowels)\n", word, (int)strlen(word), count_vowels(word));
    to_upper(word);
    printf("upper: %s, first char code %d, as char %c\n", word, word[0], word[0]);
    char secret[] = "hello";
    for (int i = 0; secret[i] != '\0'; i++) {
        secret[i] = (char)caesar_shift(secret[i], 3);
    }
    printf("caesar: %s\n", secret);

    struct Point p = {0, 0};
    struct Point q = {3, 4};
    printf("distance = %.3f\n", distance(p, q));
    printf("shapes: %s %s %s (%d)\n", shape_name(CIRCLE), shape_name(SQUARE), shape_name(TRIANGLE), TRIANGLE);

    int a = next_id();
    int b = next_id();
    printf("ids: %d %d\n", a, b);
    matrix_demo();

    std::vector<int> squares;
    for (int i = 1; i <= 5; i++) {
        squares.push_back(i * i);
    }
    std::string label = "squares";
    label += ":";
    std::cout << label << " " << squares.size() << " items, last " << squares[squares.size() - 1]
              << std::endl;
    double ratio = 22.0 / 7;
    char grade = 'B';
    std::cout << "ratio " << ratio << " grade " << grade << " calls " << total_calls << std::endl;
    int x = 10;
    x += 5;
    x /= 4;
    x %= 3;
    int y = x > 0 ? x * 100 : -1;
    printf("x=%d y=%d hex=%x padded=[%5d] [%-4d]\n", x, y, 255, 42, 7);
    return 0;
}
