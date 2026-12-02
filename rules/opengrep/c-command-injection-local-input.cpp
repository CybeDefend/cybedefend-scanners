// Annotated test file for c-command-injection-local-input (C++). Deliberately vulnerable: do not run.
#include <cstdlib>
#include <iostream>
#include <string>

void ask() {
    std::string host;
    std::cin >> host;
    std::string cmd = "ping -c 1 " + host;
    // ruleid: c-command-injection-local-input
    std::system(cmd.c_str());
}

void ask_line() {
    std::string line;
    std::getline(std::cin, line);
    // ruleid: c-command-injection-local-input
    std::system(("echo " + line).c_str());
}

void ask_number() {
    std::string n;
    std::cin >> n;
    std::string cmd = "sleep " + std::to_string(std::stoi(n));
    // ok: c-command-injection-local-input
    std::system(cmd.c_str());
}
