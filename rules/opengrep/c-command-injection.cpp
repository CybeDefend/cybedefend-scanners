// Annotated test file for c-command-injection (C++ HTTP libraries). Deliberately vulnerable: do not run.
#include <cstdlib>
#include <string>
#include <httplib.h>
#include <crow.h>
#include <drogon/drogon.h>

using namespace drogon;

void routes(httplib::Server &svr) {
    svr.Get("/ping", [](const httplib::Request &req, httplib::Response &res) {
        std::string host = req.get_param_value("host");
        std::string cmd = "ping -c 1 " + host;
        // ruleid: c-command-injection
        std::system(cmd.c_str());
    });
    svr.Post("/run", [](const httplib::Request &req, httplib::Response &res) {
        // ruleid: c-command-injection
        popen(req.body.c_str(), "r");
    });
    svr.Get("/fixed", [](const httplib::Request &req, httplib::Response &res) {
        // ok: c-command-injection
        std::system("uptime");
    });
}

void crow_routes(crow::SimpleApp &app) {
    CROW_ROUTE(app, "/convert")([](const crow::request &req) {
        std::string f = req.url_params.get("file");
        // ruleid: c-command-injection
        system(("convert " + f + " out.png").c_str());
        return crow::response(200);
    });
}

class Tools : public HttpController<Tools> {
  public:
    void lookup(const HttpRequestPtr &req, std::function<void(const HttpResponsePtr &)> &&callback) {
        auto name = req->getParameter("name");
        std::string cmd = "nslookup " + name;
        // ruleid: c-command-injection
        std::system(cmd.c_str());
    }
    void numeric(const HttpRequestPtr &req, std::function<void(const HttpResponsePtr &)> &&callback) {
        int n = std::stoi(req->getParameter("n"));
        std::string cmd = "seq " + std::to_string(n);
        // ok: c-command-injection
        std::system(cmd.c_str());
    }
};

struct Options { std::string body; };
void not_a_request(const Options &req) {
    // ok: c-command-injection
    std::system(req.body.c_str());
}
