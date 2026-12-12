// Annotated test file for kotlin-mcp-tool-command-injection. Deliberately vulnerable: do not run.
package demo

import io.modelcontextprotocol.kotlin.sdk.server.Server
import io.modelcontextprotocol.kotlin.sdk.types.CallToolResult
import io.modelcontextprotocol.kotlin.sdk.types.TextContent
import kotlinx.serialization.json.jsonPrimitive
import org.springframework.ai.tool.annotation.Tool

val SERVICES = setOf("nginx", "redis")

fun Server.registerShellTools() {
    addTool(name = "run", description = "Run a command") { request ->
        val command = request.arguments?.get("command")?.jsonPrimitive?.content ?: ""
        // ruleid: kotlin-mcp-tool-command-injection
        val proc = ProcessBuilder("bash", "-c", command).start()
        CallToolResult(content = listOf(TextContent(proc.inputStream.bufferedReader().readText())))
    }

    addTool(name = "version", description = "Version of a program") {
        val program = it.arguments?.get("program")?.jsonPrimitive?.content ?: "git"
        // ruleid: kotlin-mcp-tool-command-injection
        ProcessBuilder(program, "--version").start()
        CallToolResult(content = listOf(TextContent("ok")))
    }

    addTool(name = "restart", description = "Restart a service") { request ->
        val service = request.arguments?.get("service")?.jsonPrimitive?.content ?: ""
        if (service !in SERVICES) {
            return@addTool CallToolResult(content = listOf(TextContent("unknown service")), isError = true)
        }
        // ok: kotlin-mcp-tool-command-injection
        ProcessBuilder("sh", "-c", "systemctl restart $service").start()
        CallToolResult(content = listOf(TextContent("ok")))
    }

    addTool(name = "tail", description = "Tail the log") { request ->
        val lines = request.arguments?.get("lines")?.jsonPrimitive?.int ?: 10
        // ok: kotlin-mcp-tool-command-injection
        Runtime.getRuntime().exec("tail -n $lines /var/log/app.log")
        CallToolResult(content = listOf(TextContent("ok")))
    }
}

class GitTools {
    @Tool(description = "Show the log of a branch")
    fun gitLog(branch: String): String {
        // ruleid: kotlin-mcp-tool-command-injection
        Runtime.getRuntime().exec("git log $branch")
        return "ok"
    }

    @Tool(description = "Show the log of a branch, safely")
    fun gitLogSafe(branch: String): String {
        // ok: kotlin-mcp-tool-command-injection
        ProcessBuilder("git", "log", "--", branch).start()
        return "ok"
    }

    @Tool(description = "Uptime")
    fun uptime(): String {
        // ok: kotlin-mcp-tool-command-injection
        Runtime.getRuntime().exec("uptime")
        return "ok"
    }

    fun notATool(command: String) {
        // ok: kotlin-mcp-tool-command-injection
        Runtime.getRuntime().exec(command)
    }
}

class ExtraShellTools {
    @Tool(description = "Search the logs")
    fun grepLogs(pattern: String): String {
        // ruleid: kotlin-mcp-tool-command-injection
        val command = mutableListOf("sh", "-c", "grep -r $pattern /var/log/app")
        return ProcessBuilder(command).start().inputStream.bufferedReader().readText()
    }

    @Tool(description = "Search the logs, safely")
    fun grepLogsSafe(pattern: String): String {
        // ok: kotlin-mcp-tool-command-injection
        val command = mutableListOf("grep", "-r", "--", pattern, "/var/log/app")
        return ProcessBuilder(command).start().inputStream.bufferedReader().readText()
    }

    @Tool(description = "Disk usage of a known volume")
    fun diskUsage(volume: String): String {
        val path = when (volume) {
            "data" -> "/srv/data"
            "logs" -> "/var/log"
            else -> return "unknown volume"
        }
        // ok: kotlin-mcp-tool-command-injection
        return ProcessBuilder("sh", "-c", "du -sh $path").start().inputStream.bufferedReader().readText()
    }
}

// --- Flows that cross a function or a class (cross-file analysis) ---
fun Server.registerMcpToolCommandInjectionFlowTools() {
    addTool(name = "flow", description = "Cross-function flow") { request ->
        val input = request.arguments?.get("input")?.jsonPrimitive?.content ?: ""
        // The tool argument is handed to a top-level function and to another class.
        mcpToolCommandInjectionInner(input)
        McpToolCommandInjectionFlowWorker.run(input)
        val constant = mcpToolCommandInjectionConstant(input)
        // ok: kotlin-mcp-tool-command-injection
        ProcessBuilder("bash", "-c", constant).start()
        CallToolResult(content = listOf(TextContent("done")))
    }
}

fun mcpToolCommandInjectionInner(value: String) {
    // ruleid: kotlin-mcp-tool-command-injection
    ProcessBuilder("bash", "-c", value).start()
}

fun mcpToolCommandInjectionConstant(s: String): String {
    return "fixed"
}

object McpToolCommandInjectionFlowWorker {
    fun run(value: String) {
        // ruleid: kotlin-mcp-tool-command-injection
        ProcessBuilder("bash", "-c", value).start()
    }
}
