#ifndef MATHLIB_H
#define MATHLIB_H

#define MAX_N 10
#define SCALE 3

enum Shape { CIRCLE, SQUARE = 4, TRIANGLE };

struct Point {
    int x;
    int y;
};

int gcd(int a, int b);
long factorial(int n);
int fib(int n);
int is_prime(int n);
int count_primes(int limit);
int power(int base, int exp);
double distance(struct Point a, struct Point b);
int next_id(void);

#endif
