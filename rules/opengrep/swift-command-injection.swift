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

// --- Flows that cross a function or a type (cross-file analysis) ---
func commandInjectionFlowRoutes(_ app: Application) throws {
    app.get("flow") { req -> String in
        let input = req.query["input"] ?? ""
        // The request value is handed to a top-level function, to a method of
        // a value created here and to a static method.
        commandInjectionTopLevel(input)
        let local = CommandInjectionFlowWorker()
        local.run(input)
        CommandInjectionFlowWorker.runStatic(input)
        // A helper that returns its argument keeps the taint.
        let same = commandInjectionUnchanged(input)
        // ruleid: swift-command-injection
        system("ping -c 1 " + same)
        // A helper that returns a constant, whatever it was given, drops it.
        let constant = commandInjectionConstant(input)
        // ok: swift-command-injection
        system("ping -c 1 " + constant)
        return "done"
    }
}

struct CommandInjectionFlowController {
    let worker: CommandInjectionFlowWorker

    func handle(req: Request) throws -> String {
        let input = req.query["input"] ?? ""
        // A method of the same type, and a method of a stored property
        // reached through self.
        inner(input)
        self.worker.viaSelf(input)
        return "done"
    }

    func inner(_ value: String) {
        // ruleid: swift-command-injection
        system("ping -c 1 " + value)
    }
}

final class CommandInjectionFlowWorker {
    func run(_ value: String) {
        // ruleid: swift-command-injection
        system("ping -c 1 " + value)
    }

    static func runStatic(_ value: String) {
        // ruleid: swift-command-injection
        system("ping -c 1 " + value)
    }

    func viaSelf(_ value: String) {
        // ruleid: swift-command-injection
        system("ping -c 1 " + value)
    }
}

func commandInjectionTopLevel(_ value: String) {
    // ruleid: swift-command-injection
    system("ping -c 1 " + value)
}

func commandInjectionUnchanged(_ value: String) -> String {
    return value
}

func commandInjectionConstant(_ value: String) -> String {
    return "fixed"
}

func moreProcessForms(_ app: Application) throws {
    app.get("tool2") { req async throws -> String in
        guard let tool = req.query["tool"] else { throw Abort(.badRequest) }
        let task = Process()
        // ruleid: swift-command-injection
        task.executableURL = URL(filePath: tool)
        try task.run()
        return "ok"
    }

    app.get("sh-run") { req async throws -> String in
        let cmd = try req.query.get(String.self, at: "cmd")
        // ruleid: swift-command-injection
        _ = try Process.run(URL(fileURLWithPath: "/bin/sh"), arguments: ["-c", cmd])
        return "ok"
    }

    app.get("arg-run") { req async throws -> String in
        let name = try req.query.get(String.self, at: "name")
        // ok: swift-command-injection
        _ = try Process.run(URL(fileURLWithPath: "/usr/bin/file"), arguments: ["--", name])
        return "ok"
    }
}
