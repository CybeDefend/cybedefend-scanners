// Annotated test file for java-mcp-tool-path-traversal. Deliberately vulnerable: do not run.
package demo;

import io.modelcontextprotocol.server.McpServerFeatures;
import io.modelcontextprotocol.spec.McpSchema;
import io.modelcontextprotocol.spec.McpSchema.CallToolResult;
import java.io.FileInputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import org.springframework.ai.tool.annotation.Tool;

public class FileTools {
    private static final Path ROOT = Paths.get("/srv/workspace").toAbsolutePath().normalize();

    McpServerFeatures.SyncToolSpecification read() {
        return McpServerFeatures.SyncToolSpecification.builder()
            .tool(McpSchema.Tool.builder().name("read").build())
            .callHandler((exchange, request) -> {
                String path = (String) request.arguments().get("path");
                try {
                    // ruleid: java-mcp-tool-path-traversal
                    String text = Files.readString(Path.of(path));
                    return CallToolResult.builder().addTextContent(text).build();
                } catch (Exception e) {
                    throw new RuntimeException(e);
                }
            })
            .build();
    }

    @Tool(description = "Write a file")
    public String write(String name, String content) throws Exception {
        Path target = ROOT.resolve(name);
        // ruleid: java-mcp-tool-path-traversal
        Files.writeString(target, content);
        return "ok";
    }

    @Tool(description = "Open a stream")
    public String open(String name) throws Exception {
        // ruleid: java-mcp-tool-path-traversal
        try (FileInputStream in = new FileInputStream("/srv/workspace/" + name)) {
            return new String(in.readAllBytes());
        }
    }

    @Tool(description = "Delete a file")
    public String delete(String name) throws Exception {
        // ruleid: java-mcp-tool-path-traversal
        Files.deleteIfExists(ROOT.resolve(name));
        return "ok";
    }

    @Tool(description = "Read a file in the workspace")
    public String readConfined(String name) throws Exception {
        Path resolved = ROOT.resolve(name).normalize();
        if (!resolved.startsWith(ROOT)) {
            throw new SecurityException("outside the workspace");
        }
        // ok: java-mcp-tool-path-traversal
        return Files.readString(resolved);
    }

    @Tool(description = "Read a validated file")
    public String readValidated(String name) throws Exception {
        Path safe = validatePath(name);
        // ok: java-mcp-tool-path-traversal
        return Files.readString(safe);
    }

    @Tool(description = "Read by file name")
    public String readName(String name) throws Exception {
        // ok: java-mcp-tool-path-traversal
        return Files.readString(ROOT.resolve(Paths.get(name).getFileName()));
    }

    @Tool(description = "Read a page")
    public String page(int number) throws Exception {
        // ok: java-mcp-tool-path-traversal
        return Files.readString(ROOT.resolve("page-" + number + ".md"));
    }

    public String notATool(String name) throws Exception {
        // ok: java-mcp-tool-path-traversal
        return Files.readString(Path.of(name));
    }

    private Path validatePath(String name) {
        return ROOT;
    }
}

// Adversarial cases (fully qualified names, look-alikes, safe twins).
class Extra_java_mcp_tool_path_traversal {

    @Tool(description = "read a document")
    String read(String path) throws Exception {
        // ruleid: java-mcp-tool-path-traversal
        String a = new String(java.nio.file.Files.readAllBytes(java.nio.file.Paths.get(path)));
        // ruleid: java-mcp-tool-path-traversal
        String b = java.nio.file.Files.readString(java.nio.file.Path.of("/srv/docs").resolve(path));
        // ok: java-mcp-tool-path-traversal
        String c = java.nio.file.Files.readString(java.nio.file.Path.of("/srv/docs/index.md"));
        return a + b + c;
    }

    String notATool(String path) throws Exception {
        // ok: java-mcp-tool-path-traversal
        return new String(java.nio.file.Files.readAllBytes(java.nio.file.Paths.get(path)));
    }
}

// --- Flows across methods and classes (inter-procedural analysis) ---

class FileFlowTools {
    private final FileFlowRunner runner = new FileFlowRunner();

    // the finding is reported in the helper class, where the value is used
    @Tool(description = "Runs the helper")
    public String viaHelper(String value) throws Exception {
        return runner.run(value);
    }

    @Tool(description = "Uses a value built by the helper")
    public String valueBuiltByHelper(String value) throws Exception {
        String built = runner.decorate(value);
        // ruleid: java-mcp-tool-path-traversal
        java.nio.file.Files.readString(java.nio.file.Paths.get("/srv/workspace/" + built));
        return "";
    }

    @Tool(description = "Uses a constant returned by the helper")
    public String constantFromHelper(String value) throws Exception {
        String fixed = runner.fixedValue(value);
        // ok: java-mcp-tool-path-traversal
        java.nio.file.Files.readString(java.nio.file.Paths.get("/srv/workspace/" + fixed));
        return "";
    }
}

class FileFlowRunner {

    String run(String v) throws Exception {
        // ruleid: java-mcp-tool-path-traversal
        java.nio.file.Files.readString(java.nio.file.Paths.get("/srv/workspace/" + v));
        return "";
    }

    String decorate(String v) {
        return v + "-suffix";
    }

    String fixedValue(String v) {
        return "fixed";
    }

    String neverCalledWithToolInput(String v) throws Exception {
        // ok: java-mcp-tool-path-traversal
        java.nio.file.Files.readString(java.nio.file.Paths.get("/srv/workspace/" + v));
        return "";
    }
}
