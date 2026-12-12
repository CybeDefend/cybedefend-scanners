// Annotated test file for kotlin-mcp-tool-ssrf. Deliberately vulnerable: do not run.
package demo

import io.ktor.client.HttpClient
import io.ktor.client.request.get
import io.modelcontextprotocol.kotlin.sdk.server.Server
import io.modelcontextprotocol.kotlin.sdk.types.CallToolResult
import io.modelcontextprotocol.kotlin.sdk.types.TextContent
import java.net.URI
import java.net.URL
import kotlinx.serialization.json.jsonPrimitive
import org.springframework.ai.tool.annotation.Tool

val ALLOWED_HOSTS = setOf("docs.example.com")

fun Server.registerWebTools(httpClient: HttpClient) {
    addTool(name = "fetch", description = "Fetch a URL") { request ->
        val url = request.arguments?.get("url")?.jsonPrimitive?.content ?: ""
        // ruleid: kotlin-mcp-tool-ssrf
        val body = URL(url).readText()
        CallToolResult(content = listOf(TextContent(body)))
    }

    addTool(name = "status", description = "Status of a host") { request ->
        val host = request.arguments?.get("host")?.jsonPrimitive?.content ?: ""
        // ruleid: kotlin-mcp-tool-ssrf
        val resp = httpClient.get("http://" + host + "/status")
        CallToolResult(content = listOf(TextContent(resp.toString())))
    }

    addTool(name = "alerts", description = "Weather alerts") { request ->
        val state = request.arguments?.get("state")?.jsonPrimitive?.content ?: ""
        // The host is fixed: the argument fills the path.
        // ok: kotlin-mcp-tool-ssrf
        val resp = httpClient.get("https://api.weather.gov/alerts/active/area/" + state)
        CallToolResult(content = listOf(TextContent(resp.toString())))
    }
}

class WebTools {
    @Tool(description = "Fetch a page")
    fun page(url: String): String {
        // ruleid: kotlin-mcp-tool-ssrf
        return URL(url).readText()
    }

    @Tool(description = "Allowed hosts only")
    fun allowed(url: String): String {
        require(URI(url).host in ALLOWED_HOSTS)
        // ok: kotlin-mcp-tool-ssrf
        return URL(url).readText()
    }

    fun notATool(url: String): String {
        // ok: kotlin-mcp-tool-ssrf
        return URL(url).readText()
    }
}

// --- Flows that cross a function or a class (cross-file analysis) ---
fun Server.registerMcpToolSsrfFlowTools() {
    addTool(name = "flow", description = "Cross-function flow") { request ->
        val input = request.arguments?.get("input")?.jsonPrimitive?.content ?: ""
        // The tool argument is handed to a top-level function and to another class.
        mcpToolSsrfInner(input)
        McpToolSsrfFlowWorker.run(input)
        val constant = mcpToolSsrfConstant(input)
        // ok: kotlin-mcp-tool-ssrf
        URL(constant).readText()
        CallToolResult(content = listOf(TextContent("done")))
    }
}

fun mcpToolSsrfInner(value: String) {
    // ruleid: kotlin-mcp-tool-ssrf
    URL(value).readText()
}

fun mcpToolSsrfConstant(s: String): String {
    return "fixed"
}

object McpToolSsrfFlowWorker {
    fun run(value: String) {
        // ruleid: kotlin-mcp-tool-ssrf
        URL(value).readText()
    }
}
