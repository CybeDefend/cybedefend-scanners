// Annotated test file for java-mcp-tool-ssrf. Deliberately vulnerable: do not run.
package demo;

import io.modelcontextprotocol.server.McpServerFeatures;
import io.modelcontextprotocol.spec.McpSchema;
import java.net.URI;
import java.net.URL;
import java.net.URLEncoder;
import java.net.http.HttpRequest;
import java.nio.charset.StandardCharsets;
import java.util.Set;
import org.springframework.ai.tool.annotation.Tool;
import org.springframework.web.client.RestTemplate;

public class WebTools {
    private static final String API_BASE = "https://api.weather.gov";
    private static final Set<String> ALLOWED_HOSTS = Set.of("docs.example.com");
    private final RestTemplate restTemplate = new RestTemplate();

    McpServerFeatures.SyncToolSpecification fetch() {
        return McpServerFeatures.SyncToolSpecification.builder()
            .tool(McpSchema.Tool.builder().name("fetch").build())
            .callHandler((exchange, request) -> {
                String url = (String) request.arguments().get("url");
                try {
                    // ruleid: java-mcp-tool-ssrf
                    var conn = new URL(url).openConnection();
                    return null;
                } catch (Exception e) {
                    throw new RuntimeException(e);
                }
            })
            .build();
    }

    @Tool(description = "Fetch a page")
    public String page(String url) {
        // ruleid: java-mcp-tool-ssrf
        return restTemplate.getForObject(url, String.class);
    }

    @Tool(description = "Call a webhook")
    public String hook(String host) {
        // ruleid: java-mcp-tool-ssrf
        HttpRequest req = HttpRequest.newBuilder(URI.create("http://" + host + "/hook")).build();
        return req.toString();
    }

    @Tool(description = "Forecast")
    public String forecast(String lat, String lon) {
        // ok: java-mcp-tool-ssrf
        return restTemplate.getForObject(API_BASE + "/points/" + lat + "," + lon, String.class);
    }

    @Tool(description = "Alerts")
    public String alerts(String state) {
        // ok: java-mcp-tool-ssrf
        return restTemplate.getForObject("https://api.weather.gov/alerts?area=" + URLEncoder.encode(state, StandardCharsets.UTF_8), String.class);
    }

    @Tool(description = "Allowed hosts only")
    public String allowed(String url) {
        if (!ALLOWED_HOSTS.contains(URI.create(url).getHost())) {
            throw new IllegalArgumentException("host not allowed");
        }
        // ok: java-mcp-tool-ssrf
        return restTemplate.getForObject(url, String.class);
    }

    public String notATool(String url) {
        // ok: java-mcp-tool-ssrf
        return restTemplate.getForObject(url, String.class);
    }
}

// Adversarial cases (fully qualified names, look-alikes, safe twins).
class Extra_java_mcp_tool_ssrf {

    @Tool(description = "fetch a page")
    String fetch(String url, RestTemplate rest) throws Exception {
        // ruleid: java-mcp-tool-ssrf
        String a = rest.getForObject(url, String.class);
        // ruleid: java-mcp-tool-ssrf
        java.io.InputStream in = new java.net.URL(url).openStream();
        // ok: java-mcp-tool-ssrf
        String b = rest.getForObject("https://api.example.com/items/{id}", String.class, url);
        return a + b;
    }
}

// --- Flows across methods and classes (inter-procedural analysis) ---

class FetchFlowTools {
    private final FetchFlowRunner runner = new FetchFlowRunner();

    // the finding is reported in the helper class, where the value is used
    @Tool(description = "Runs the helper")
    public String viaHelper(String value) throws Exception {
        return runner.run(value);
    }

    @Tool(description = "Uses a value built by the helper")
    public String valueBuiltByHelper(String value) throws Exception {
        String built = runner.decorate(value);
        // ruleid: java-mcp-tool-ssrf
        new java.net.URL(built).openConnection();
        return "";
    }

    @Tool(description = "Uses a constant returned by the helper")
    public String constantFromHelper(String value) throws Exception {
        String fixed = runner.fixedValue(value);
        // ok: java-mcp-tool-ssrf
        new java.net.URL(fixed).openConnection();
        return "";
    }
}

class FetchFlowRunner {

    String run(String v) throws Exception {
        // ruleid: java-mcp-tool-ssrf
        new java.net.URL(v).openConnection();
        return "";
    }

    String decorate(String v) {
        return v + "-suffix";
    }

    String fixedValue(String v) {
        return "fixed";
    }

    String neverCalledWithToolInput(String v) throws Exception {
        // ok: java-mcp-tool-ssrf
        new java.net.URL(v).openConnection();
        return "";
    }
}
