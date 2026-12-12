// Annotated test file for c-path-traversal (C++ HTTP libraries). Deliberately vulnerable: do not run.
#include <fstream>
#include <string>
#include <httplib.h>
#include <crow.h>

void routes(httplib::Server &svr) {
    svr.Get("/download", [](const httplib::Request &req, httplib::Response &res) {
        std::string path = "/srv/files/" + req.get_param_value("name");
        // Known limit: the taint engine does not see the constructor argument of a stream
        // declaration as a sink, so std::ifstream in(path) is not reported.
        // todoruleid: c-path-traversal
        std::ifstream in(path, std::ios::binary);
        std::string body((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        res.set_content(body, "application/octet-stream");
        // ruleid: c-path-traversal
        FILE *f = fopen(path.c_str(), "rb");
        fclose(f);
    });
    svr.Get("/static", [](const httplib::Request &req, httplib::Response &res) {
        // ok: c-path-traversal
        std::ifstream in("/srv/files/index.html");
    });
}

void crow_routes(crow::SimpleApp &app) {
    CROW_ROUTE(app, "/log")([](const crow::request &req) {
        std::string name = req.url_params.get("name");
        // ruleid: c-path-traversal
        FILE *f = fopen(("/var/log/app/" + name).c_str(), "r");
        fclose(f);
        return crow::response(200);
    });
}

void stream_opened_later(int sock) {
    char name[256] = "/srv/files/";
    size_t used = strlen(name);
    recv(sock, name + used, sizeof(name) - used - 1, 0);
    std::ifstream in;
    // ruleid: c-path-traversal
    in.open(name);
    in.close();
}

void stream_opened_later_using(int sock) {
    char name[256];
    int got = recv(sock, name, sizeof(name) - 1, 0);
    if (got <= 0) return;
    name[got] = '\0';
    ofstream out;
    // ruleid: c-path-traversal
    out.open((char *)name);
    // Known limit: Opengrep 2.1.0 parses "ifstream again(name);" as a function
    // declaration (the name is read as a parameter type), so no taint reaches it.
    // todoruleid: c-path-traversal
    ifstream again(name);
}

void unrelated_open(int sock, Device &port) {
    char name[64];
    recv(sock, name, sizeof(name) - 1, 0);
    /* open() of an object that is not a file stream */
    // ok: c-path-traversal
    port.open(name);
    std::ifstream fixed;
    // ok: c-path-traversal
    fixed.open("/etc/service.conf");
}
