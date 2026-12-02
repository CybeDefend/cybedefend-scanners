// Annotated test file for c-insecure-random (C++). Deliberately vulnerable: do not run.
#include <cstdlib>
#include <string>

std::string generate_session_token() {
    std::string t;
    for (int i = 0; i < 32; i++)
        // ruleid: c-insecure-random
        t += "0123456789abcdef"[std::rand() % 16];
    return t;
}

int pick_color() {
    // ok: c-insecure-random
    return std::rand() % 8;
}
