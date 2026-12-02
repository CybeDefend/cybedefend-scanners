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
