#ifndef VULNERABLE_H
#define VULNERABLE_H

#include <cstddef>
#include <string>
#include <vector>

int check_login(const char* user, const char* pass);
void greet_user(void);
void copy_title(const char* input);
int* make_table(int count);
void open_report(const char* name);
void summarize(const char* text);
double average_scaled(const double* values, int n, double scale, double offset);
int count_spaces(const char* s);
size_t total_length(std::vector<std::string> names);
int classify(int x);

#endif
