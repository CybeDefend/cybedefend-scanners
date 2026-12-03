// Annotated test file for swift-command-injection. Deliberately vulnerable: do not run.
import Foundation
import Vapor

struct ConvertRequest: Content {
    var file: String
    var format: String
}

func routes(_ app: Application) throws {
    app.post("ping") { req async throws -> String in
        let host = try req.content.get(String.self, at: "host")
        let task = Process()
        task.executableURL = URL(fileURLWithPath: "/bin/sh")
        // ruleid: swift-command-injection
        task.arguments = ["-c", "ping -c 1 " + host]
        try task.run()
        return "ok"
    }

    app.get("tool") { req async throws -> String in
        guard let tool = req.query["tool"] else { throw Abort(.badRequest) }
        let task = Process()
        // ruleid: swift-command-injection
        task.executableURL = URL(fileURLWithPath: tool)
        try task.run()
        return "ok"
    }

    app.post("convert") { req async throws -> String in
        let body = try req.content.decode(ConvertRequest.self)
        let cmd = "convert \(body.file) out.\(body.format)"
        // ruleid: swift-command-injection
        let p = Process.launchedProcess(launchPath: "/bin/bash", arguments: ["-c", cmd])
        p.waitUntilExit()
        return "ok"
    }

    app.get("legacy") { req -> String in
        let path = req.headers.first(name: "X-Script") ?? ""
        let task = Process()
        // ruleid: swift-command-injection
        task.launchPath = path
        task.launch()
        return "ok"
    }

    app.get("args") { req async throws -> String in
        let host = req.query["host"] ?? "localhost"
        let task = Process()
        task.executableURL = URL(fileURLWithPath: "/sbin/ping")
        // One argument of a fixed program, no shell.
        // ok: swift-command-injection
        task.arguments = ["-c", "1", host]
        try task.run()
        return "ok"
    }

    app.get("count") { req async throws -> String in
        let n = req.query[Int.self, at: "n"] ?? 1
        let task = Process()
        task.executableURL = URL(fileURLWithPath: "/bin/sh")
        // ok: swift-command-injection
        task.arguments = ["-c", "seq \(n)"]
        try task.run()
        return "ok"
    }

    app.get("const") { req async throws -> String in
        let task = Process()
        // ok: swift-command-injection
        task.executableURL = URL(fileURLWithPath: "/usr/bin/uptime")
        // ok: swift-command-injection
        task.arguments = ["-c", "uptime"]
        try task.run()
        return "ok"
    }
}

func backup(directory: String) throws {
    let task = Process()
    task.executableURL = URL(fileURLWithPath: "/bin/sh")
    // Not reached by the request in this function.
    // ok: swift-command-injection
    task.arguments = ["-c", "tar czf backup.tgz " + directory]
    try task.run()
}


// --- adversarial cases ---
func convertUpload(req: Request) throws {
    let name = try req.query.get(String.self, at: "file")
    let task = Process()
    task.executableURL = URL(fileURLWithPath: "/bin/sh")
    // ruleid: swift-command-injection
    task.arguments = ["-c", "convert /srv/in/\(name) /srv/out/\(name).png"]
    try task.run()
}

func convertUploadArgv(req: Request) throws {
    let name = try req.query.get(String.self, at: "file")
    let task = Process()
    task.executableURL = URL(fileURLWithPath: "/usr/bin/convert")
    /* a fixed program and the value as one argument: no shell parses it */
    // ok: swift-command-injection
    task.arguments = ["/srv/in/" + name, "/srv/out/out.png"]
    try task.run()
}

func resizeBy(req: Request) throws {
    let width = try req.query.get(Int.self, at: "w")
    let task = Process()
    task.executableURL = URL(fileURLWithPath: "/bin/sh")
    // ok: swift-command-injection
    task.arguments = ["-c", "mogrify -resize \(width) /srv/in/a.png"]
    try task.run()
}
