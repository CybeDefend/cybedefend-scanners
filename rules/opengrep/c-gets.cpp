// Annotated test file for c-gets (C++). Deliberately vulnerable: do not run.
#include <cstdio>
#include <iostream>
#include <string>

void read_line() {
    char buf[32];
    // ruleid: c-gets
    std::gets(buf);
    std::string s;
    // ok: c-gets
    std::getline(std::cin, s);
}
