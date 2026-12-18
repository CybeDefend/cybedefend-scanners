// Annotated test file for java-mcp-tool-command-injection. Deliberately vulnerable: do not run.
package demo;

import io.modelcontextprotocol.server.McpServerFeatures;
import io.modelcontextprotocol.server.McpSyncServerExchange;
import io.modelcontextprotocol.spec.McpSchema;
import io.modelcontextprotocol.spec.McpSchema.CallToolRequest;
import io.modelcontextprotocol.spec.McpSchema.CallToolResult;
import java.util.List;
import java.util.Set;
import org.springframework.ai.tool.annotation.Tool;
import org.springframework.ai.tool.annotation.ToolParam;

public class ShellTools {
    private static final Set<String> SERVICES = Set.of("nginx", "redis");

    McpServerFeatures.SyncToolSpecification run() {
        return McpServerFeatures.SyncToolSpecification.builder()
            .tool(McpSchema.Tool.builder().name("run").build())
            .callHandler((exchange, request) -> {
                String command = (String) request.arguments().get("command");
                try {
                    // ruleid: java-mcp-tool-command-injection
                    Process p = Runtime.getRuntime().exec(command);
                    return CallToolResult.builder().addTextContent(new String(p.getInputStream().readAllBytes())).build();
                } catch (Exception e) {
                    throw new RuntimeException(e);
                }
            })
            .build();
    }

    McpServerFeatures.SyncToolSpecification grep(McpSchema.Tool tool) {
        return new McpServerFeatures.SyncToolSpecification(tool, (exchange, args) -> {
            String pattern = String.valueOf(args.get("pattern"));
            // ruleid: java-mcp-tool-command-injection
            ProcessBuilder pb = new ProcessBuilder("bash", "-c", "grep -rn '" + pattern + "' .");
            return null;
        });
    }

    private CallToolResult handle(McpSyncServerExchange exchange, CallToolRequest request) throws Exception {
        String prog = (String) request.arguments().get("program");
        // ruleid: java-mcp-tool-command-injection
        new ProcessBuilder(prog, "--version").start();
        return null;
    }

    @Tool(description = "Show the log of a branch")
    public String gitLog(@ToolParam(description = "branch") String branch) throws Exception {
        // ruleid: java-mcp-tool-command-injection
        Runtime.getRuntime().exec("git log " + branch);
        return "ok";
    }

    @Tool(description = "Show the log of a branch, safely")
    public String gitLogSafe(String branch) throws Exception {
        // The value stays one argument of a fixed program.
        // ok: java-mcp-tool-command-injection
        new ProcessBuilder("git", "log", "--", branch).start();
        return "ok";
    }

    @Tool(description = "Restart a service")
    public String restart(String service) throws Exception {
        if (!SERVICES.contains(service)) {
            throw new IllegalArgumentException("unknown service");
        }
        // ok: java-mcp-tool-command-injection
        new ProcessBuilder("sh", "-c", "systemctl restart " + service).start();
        return "ok";
    }

    @Tool(description = "Tail a log")
    public String tail(int lines) throws Exception {
        // ok: java-mcp-tool-command-injection
        Runtime.getRuntime().exec("tail -n " + lines + " /var/log/app.log");
        return "ok";
    }

    @Tool(description = "Uptime")
    public String uptime() throws Exception {
        // ok: java-mcp-tool-command-injection
        Runtime.getRuntime().exec("uptime");
        return "ok";
    }

    public void notATool(String command) throws Exception {
        // ok: java-mcp-tool-command-injection
        Runtime.getRuntime().exec(command);
    }
}

// Adversarial cases (fully qualified names, look-alikes, safe twins).
class Extra_java_mcp_tool_command_injection {
    static final java.util.Set<String> SERVICES = java.util.Set.of("nginx", "redis");

    @Tool(description = "restart a service")
    String restart(@ToolParam(description = "service") String service) throws Exception {
        // ruleid: java-mcp-tool-command-injection
        new ProcessBuilder("sh", "-c", "systemctl status " + service).start();
        if (SERVICES.contains(service)) {
            // ok: java-mcp-tool-command-injection
            new ProcessBuilder("systemctl", "status", service).start();
        }
        return "ok";
    }

    String notATool(String service) throws Exception {
        // ok: java-mcp-tool-command-injection
        Runtime.getRuntime().exec("systemctl restart " + service);
        return "ok";
    }
}

// --- Flows across methods and classes (inter-procedural analysis) ---

class ShellFlowTools {
    private final ShellFlowRunner runner = new ShellFlowRunner();

    // the finding is reported in the helper class, where the value is used
    @Tool(description = "Runs the helper")
    public String viaHelper(String value) throws Exception {
        return runner.run(value);
    }

    @Tool(description = "Uses a value built by the helper")
    public String valueBuiltByHelper(String value) throws Exception {
        String built = runner.decorate(value);
        // ruleid: java-mcp-tool-command-injection
        new ProcessBuilder("bash", "-c", "ls /srv/" + built).start();
        return "";
    }

    @Tool(description = "Uses a constant returned by the helper")
    public String constantFromHelper(String value) throws Exception {
        String fixed = runner.fixedValue(value);
        // ok: java-mcp-tool-command-injection
        new ProcessBuilder("bash", "-c", "ls /srv/" + fixed).start();
        return "";
    }
}

class ShellFlowRunner {

    String run(String v) throws Exception {
        // ruleid: java-mcp-tool-command-injection
        new ProcessBuilder("bash", "-c", "ls /srv/" + v).start();
        return "";
    }

    String decorate(String v) {
        return v + "-suffix";
    }

    String fixedValue(String v) {
        return "fixed";
    }

    String neverCalledWithToolInput(String v) throws Exception {
        // ok: java-mcp-tool-command-injection
        new ProcessBuilder("bash", "-c", "ls /srv/" + v).start();
        return "";
    }
}
