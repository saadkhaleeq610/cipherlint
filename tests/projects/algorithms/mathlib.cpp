#include "mathlib.h"

#include <cmath>

int gcd(int a, int b) {
    while (b != 0) {
        int t = a % b;
        a = b;
        b = t;
    }
    return a;
}

long factorial(int n) {
    if (n <= 1) {
        return 1;
    }
    return n * factorial(n - 1);
}

int fib(int n) {
    int a = 0, b = 1;
    for (int i = 0; i < n; i++) {
        int next = a + b;
        a = b;
        b = next;
    }
    return a;
}

int is_prime(int n) {
    if (n < 2) {
        return 0;
    }
    for (int d = 2; d * d <= n; d++) {
        if (n % d == 0) {
            return 0;
        }
    }
    return 1;
}

int count_primes(int limit) {
    int count = 0;
    int n = 0;
    while (n < limit) {
        n++;
        if (!is_prime(n)) {
            continue;
        }
        count += 1;
    }
    return count;
}

int power(int base, int exp) {
    int result = 1;
    int unused_scale = 2 * 3 + SCALE;  // constant expression folded by the TAC optimiser
    do {
        if (exp == 0) {
            break;
        }
        result *= base;
        exp--;
    } while (exp > 0);
    return result;
}

double distance(struct Point a, struct Point b) {
    double dx = a.x - b.x;
    double dy = a.y - b.y;
    return sqrt(dx * dx + dy * dy);
}

int next_id(void) {
    static int counter = 100;
    counter++;
    return counter;
}
