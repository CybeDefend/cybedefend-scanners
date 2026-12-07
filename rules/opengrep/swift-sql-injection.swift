// Annotated test file for swift-sql-injection. Deliberately vulnerable: do not run.
import Foundation
import Vapor
import SQLKit
import SQLite3
import GRDB
import PostgresNIO

struct Filter: Content {
    var name: String
    var sort: String
}

func routes(_ app: Application) throws {
    app.get("users") { req async throws -> [User] in
        let name = req.query["name"] ?? ""
        let sql = req.db as! SQLDatabase
        // ruleid: swift-sql-injection
        return try await sql.raw(SQLQueryString("SELECT * FROM users WHERE name = '" + name + "'")).all(decoding: User.self)
    }

    app.get("users", ":id") { req async throws -> [User] in
        guard let id = req.parameters.get("id") else { throw Abort(.badRequest) }
        let sql = req.db as! SQLDatabase
        // The Swift engine drops labeled interpolation segments, so an unsafeRaw value is not followed.
        // todoruleid: swift-sql-injection
        return try await sql.raw("SELECT * FROM users WHERE id = \(unsafeRaw: id)").all(decoding: User.self)
    }

    app.post("search") { req async throws -> [User] in
        let filter = try req.content.decode(Filter.self)
        let sql = req.db as! SQLDatabase
        // ruleid: swift-sql-injection
        return try await sql.select().column("*").from("users").orderBy(SQLRaw(filter.sort)).all(decoding: User.self)
    }

    app.get("bound") { req async throws -> [User] in
        let name = req.query["name"] ?? ""
        let sql = req.db as! SQLDatabase
        // ok: swift-sql-injection
        return try await sql.raw("SELECT * FROM users WHERE name = \(bind: name)").all(decoding: User.self)
    }

    app.get("interpolated") { req async throws -> [User] in
        let name = req.query["name"] ?? ""
        let sql = req.db as! SQLDatabase
        // SQLQueryString interpolation binds every value.
        // ok: swift-sql-injection
        return try await sql.raw("SELECT * FROM users WHERE name = \(name)").all(decoding: User.self)
    }

    app.get("literal-init") { req async throws -> [User] in
        let name = req.query["name"] ?? ""
        let sql = req.db as! SQLDatabase
        // ok: swift-sql-injection
        return try await sql.raw(SQLQueryString("SELECT * FROM users WHERE name = \(name)")).all(decoding: User.self)
    }

    app.get("numeric") { req async throws -> [User] in
        let limit = req.query[Int.self, at: "limit"] ?? 10
        let sql = req.db as! SQLDatabase
        // ok: swift-sql-injection
        return try await sql.select().column("*").from("users").limit(10).orderBy(SQLRaw("id LIMIT " + String(limit))).all(decoding: User.self)
    }

    app.get("cast") { req async throws -> [User] in
        guard let page = Int(req.query["page"] ?? "1") else { throw Abort(.badRequest) }
        let sql = req.db as! SQLDatabase
        // ok: swift-sql-injection
        return try await sql.select().column("*").from("users").orderBy(SQLRaw("id OFFSET \(page * 20)")).all(decoding: User.self)
    }
}

final class LegacyController {
    let pg: PostgresConnection

    func find(req: Request) async throws {
        guard let email: String = req.query["email"] else { return }
        // ruleid: swift-sql-injection
        _ = try await pg.query(PostgresQuery(unsafeSQL: "SELECT * FROM users WHERE email = '\(email)'"), logger: req.logger)
        // PostgresQuery interpolation binds the value.
        // ok: swift-sql-injection
        _ = try await pg.query("SELECT * FROM users WHERE email = \(email)", logger: req.logger)
        let table = "users"
        // ok: swift-sql-injection
        _ = try await pg.simpleQuery("SELECT count(*) FROM " + table)
        let header = req.headers.first(name: "X-Tenant") ?? ""
        // ruleid: swift-sql-injection
        _ = try await pg.simpleQuery("SET search_path TO " + header)
    }
}

final class DeepLinks {
    var db: OpaquePointer?
    var dbQueue: DatabaseQueue!

    func application(_ app: UIApplication, open url: URL, options: [UIApplication.OpenURLOptionsKey: Any] = [:]) -> Bool {
        let tag = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems?.first?.value ?? ""
        let query = "SELECT * FROM notes WHERE tag = '\(tag)'"
        // ruleid: swift-sql-injection
        sqlite3_exec(db, query, nil, nil, nil)
        var stmt: OpaquePointer?
        // ok: swift-sql-injection
        sqlite3_prepare_v2(db, "SELECT * FROM notes WHERE tag = ?", -1, &stmt, nil)
        sqlite3_bind_text(stmt, 1, tag, -1, nil)
        try? dbQueue.write { grdb in
            // ruleid: swift-sql-injection
            try grdb.execute(sql: "DELETE FROM notes WHERE tag = '\(tag)'")
            // ok: swift-sql-injection
            try grdb.execute(sql: "DELETE FROM notes WHERE tag = ?", arguments: [tag])
            // ok: swift-sql-injection
            try grdb.execute(literal: "DELETE FROM notes WHERE tag = \(tag)")
        }
        return true
    }

    func scene(_ scene: UIScene, openURLContexts URLContexts: Set<UIOpenURLContext>) {
        guard let url = URLContexts.first?.url else { return }
        let id = url.lastPathComponent
        // ruleid: swift-sql-injection
        let rows = try? Row.fetchAll(dbQueue, sql: "SELECT * FROM notes WHERE id = " + id)
        _ = rows
    }

    func refresh(name: String) {
        // Not reached by a request or a deep link in this function.
        // ok: swift-sql-injection
        sqlite3_exec(db, "SELECT * FROM notes WHERE name = '\(name)'", nil, nil, nil)
    }
}


// --- adversarial cases ---
func searchArticles(req: Request, db: OpaquePointer?) throws -> Int32 {
    let term = try req.query.get(String.self, at: "q")
    let query = "SELECT title FROM article WHERE title LIKE '\(term)' AND premium = 0"
    var stmt: OpaquePointer?
    // ruleid: swift-sql-injection
    return sqlite3_prepare_v2(db, query, -1, &stmt, nil)
}

func searchArticlesBound(req: Request, db: OpaquePointer?) throws -> Int32 {
    let term = try req.query.get(String.self, at: "q")
    var stmt: OpaquePointer?
    // ok: swift-sql-injection
    let rc = sqlite3_prepare_v2(db, "SELECT title FROM article WHERE title LIKE ?1 AND premium = 0", -1, &stmt, nil)
    sqlite3_bind_text(stmt, 1, term, -1, nil)
    return rc
}

func articleById(req: Request, db: OpaquePointer?) throws -> Int32 {
    let id = try req.query.get(Int.self, at: "id")
    var stmt: OpaquePointer?
    // ok: swift-sql-injection
    return sqlite3_prepare_v2(db, "SELECT title FROM article WHERE id = \(id)", -1, &stmt, nil)
}

func articleSorted(req: Request, db: OpaquePointer?) throws -> Int32 {
    let wanted = try req.query.get(String.self, at: "sort")
    let column = ["title", "created_at"].contains(wanted) ? wanted : "title"
    var stmt: OpaquePointer?
    /* an allowlist written as a ternary on contains(): the engine keeps the taint of the chosen value */
    // todook: swift-sql-injection
    return sqlite3_prepare_v2(db, "SELECT title FROM article ORDER BY \(column)", -1, &stmt, nil)
}
