// Annotated test file for kotlin-mcp-tool-path-traversal. Deliberately vulnerable: do not run.
package demo

import io.modelcontextprotocol.kotlin.sdk.server.Server
import io.modelcontextprotocol.kotlin.sdk.types.CallToolResult
import io.modelcontextprotocol.kotlin.sdk.types.TextContent
import java.io.File
import java.nio.file.Files
import java.nio.file.Path
import kotlinx.serialization.json.jsonPrimitive
import org.springframework.ai.tool.annotation.Tool

val ROOT: Path = Path.of("/srv/workspace").toAbsolutePath().normalize()

fun Server.registerFileTools() {
    addTool(name = "read", description = "Read a file") { request ->
        val path = request.arguments?.get("path")?.jsonPrimitive?.content ?: ""
        // ruleid: kotlin-mcp-tool-path-traversal
        val text = File(path).readText()
        CallToolResult(content = listOf(TextContent(text)))
    }

    addTool(name = "delete", description = "Delete a file") { request ->
        val name = request.arguments?.get("name")?.jsonPrimitive?.content ?: ""
        val target = ROOT.resolve(name)
        // ruleid: kotlin-mcp-tool-path-traversal
        Files.deleteIfExists(target)
        CallToolResult(content = listOf(TextContent("deleted")))
    }

    addTool(name = "read_confined", description = "Read a workspace file") { request ->
        val name = request.arguments?.get("name")?.jsonPrimitive?.content ?: ""
        val resolved = ROOT.resolve(name).normalize()
        require(resolved.startsWith(ROOT)) { "outside the workspace" }
        // ok: kotlin-mcp-tool-path-traversal
        val text = Files.readString(resolved)
        CallToolResult(content = listOf(TextContent(text)))
    }
}

class FileTools {
    @Tool(description = "Write a file")
    fun write(name: String, content: String): String {
        // ruleid: kotlin-mcp-tool-path-traversal
        File("/srv/workspace", name).writeText(content)
        return "ok"
    }

    @Tool(description = "Read by name")
    fun readName(name: String): String {
        // ok: kotlin-mcp-tool-path-traversal
        return File("/srv/workspace", File(name).name).readText()
    }

    @Tool(description = "Read a page")
    fun page(number: Int): String {
        // ok: kotlin-mcp-tool-path-traversal
        return File("/srv/workspace/page-$number.md").readText()
    }

    @Tool(description = "Read a validated file")
    fun readValidated(name: String): String {
        val safe = validatePath(name)
        // ok: kotlin-mcp-tool-path-traversal
        return safe.readText()
    }

    fun notATool(path: String): String {
        // ok: kotlin-mcp-tool-path-traversal
        return File(path).readText()
    }

    private fun validatePath(name: String): File = File("/srv/workspace")
}

// --- Flows that cross a function or a class (cross-file analysis) ---
fun Server.registerMcpToolPathTraversalFlowTools() {
    addTool(name = "flow", description = "Cross-function flow") { request ->
        val input = request.arguments?.get("input")?.jsonPrimitive?.content ?: ""
        // The tool argument is handed to a top-level function and to another class.
        mcpToolPathTraversalInner(input)
        McpToolPathTraversalFlowWorker.run(input)
        val constant = mcpToolPathTraversalConstant(input)
        // ok: kotlin-mcp-tool-path-traversal
        File(constant).readText()
        CallToolResult(content = listOf(TextContent("done")))
    }
}

fun mcpToolPathTraversalInner(value: String) {
    // ruleid: kotlin-mcp-tool-path-traversal
    File(value).readText()
}

fun mcpToolPathTraversalConstant(s: String): String {
    return "fixed"
}

object McpToolPathTraversalFlowWorker {
    fun run(value: String) {
        // ruleid: kotlin-mcp-tool-path-traversal
        File(value).readText()
    }
}
