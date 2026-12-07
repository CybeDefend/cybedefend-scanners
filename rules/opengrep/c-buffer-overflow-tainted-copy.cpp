// Annotated test file for c-buffer-overflow-tainted-copy (C++). Deliberately vulnerable: do not run.
#include <cstring>
#include <string>
#include <httplib.h>

void routes(httplib::Server &svr) {
    svr.Get("/name", [](const httplib::Request &req, httplib::Response &res) {
        char name[32];
        std::string n = req.get_param_value("name");
        // ruleid: c-buffer-overflow-tainted-copy
        std::strcpy(name, n.c_str());
        char safe[32];
        if (n.size() >= sizeof safe) return;
        // ok: c-buffer-overflow-tainted-copy
        std::strcpy(safe, n.c_str());
    });
}
