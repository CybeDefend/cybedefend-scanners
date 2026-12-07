// Annotated test file for c-sql-injection (C++). Deliberately vulnerable: do not run.
#include <string>
#include <pqxx/pqxx>
#include <httplib.h>

void routes(httplib::Server &svr, pqxx::connection &conn) {
    svr.Get("/user", [&](const httplib::Request &req, httplib::Response &res) {
        pqxx::work txn(conn);
        std::string name = req.get_param_value("name");
        // ruleid: c-sql-injection
        pqxx::result r = txn.exec("SELECT id FROM users WHERE name = '" + name + "'");
        // ok: c-sql-injection
        pqxx::result r2 = txn.exec_params("SELECT id FROM users WHERE name = $1", name);
        // ok: c-sql-injection
        pqxx::result r3 = txn.exec("SELECT count(*) FROM users");
    });
}
