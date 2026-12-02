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
