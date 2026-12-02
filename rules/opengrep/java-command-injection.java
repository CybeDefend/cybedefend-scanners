// Annotated test file for java-command-injection. Deliberately vulnerable: do not run.
package com.example.cmd;

import java.io.IOException;
import java.util.Arrays;
import java.util.List;
import javax.servlet.http.HttpServletRequest;
import org.apache.commons.exec.CommandLine;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ToolsController {

    @GetMapping("/ping")
    public void ping(@RequestParam String host) throws IOException {
        // ruleid: java-command-injection
        Runtime.getRuntime().exec("ping -c 1 " + host);
    }

    @GetMapping("/dig")
    public void dig(@RequestParam("domain") String domain) throws IOException {
        String cmd = String.format("dig %s", domain);
        Runtime rt = Runtime.getRuntime();
        // ruleid: java-command-injection
        rt.exec(cmd);
    }

    @GetMapping("/sh")
    public void shell(@RequestParam String file) throws IOException {
        // ruleid: java-command-injection
        new ProcessBuilder("/bin/sh", "-c", "cat " + file).start();
    }

    public void shellArray(HttpServletRequest req) throws IOException {
        String dir = req.getParameter("dir");
        // ruleid: java-command-injection
        Runtime.getRuntime().exec(new String[] {"bash", "-c", "ls " + dir});
    }

    public void windows(@RequestParam String name) throws IOException {
        // ruleid: java-command-injection
        ProcessBuilder pb = new ProcessBuilder(Arrays.asList("cmd.exe", "/c", "type " + name));
        pb.start();
    }

    public void program(@RequestParam String tool) throws IOException {
        // ruleid: java-command-injection
        new ProcessBuilder(tool, "--version").start();
    }

    public void commonsExec(@RequestParam String args) {
        // ruleid: java-command-injection
        CommandLine cl = CommandLine.parse("convert " + args);
    }

    public void viaBuilder(@RequestParam String target) throws IOException {
        StringBuilder sb = new StringBuilder("nslookup ");
        sb.append(target);
        // ruleid: java-command-injection
        Runtime.getRuntime().exec(sb.toString());
    }

    // --- negatives ---

    public void argArray(@RequestParam String host) throws IOException {
        // ok: java-command-injection
        Runtime.getRuntime().exec(new String[] {"ping", "-c", "1", host});
    }

    public void argArrayVariable(@RequestParam String host) throws IOException {
        String[] cmd = {"ping", "-c", "1", host};
        // ok: java-command-injection
        Runtime.getRuntime().exec(cmd);
    }

    public void separateArgs(@RequestParam String file) throws IOException {
        // ok: java-command-injection
        new ProcessBuilder("convert", "--", file, "out.png").start();
    }

    public void listArgs(@RequestParam String file) throws IOException {
        List<String> args = List.of("wc", "-l", file);
        // ok: java-command-injection
        new ProcessBuilder(args).start();
    }

    public void numeric(@RequestParam String count) throws IOException {
        int n = Integer.parseInt(count);
        // ok: java-command-injection
        Runtime.getRuntime().exec("ping -c " + n + " localhost");
    }

    public void constant() throws IOException {
        // ok: java-command-injection
        Runtime.getRuntime().exec("uptime");
    }

    public void notRequest(String configuredBinary) throws IOException {
        // ok: java-command-injection
        Runtime.getRuntime().exec(configuredBinary + " --check");
    }

    public void shellConstantScript(@RequestParam String name) throws IOException {
        // ok: java-command-injection
        new ProcessBuilder("sh", "-c", "echo \"$1\"", "sh", name).start();
    }
}

// Request inputs of JAX-RS / Quarkus / Micronaut / Vert.x / Javalin / Spark handlers.
class FrameworkSources_java_command_injection {
    HttpServletResponse resp;
    JdbcTemplate jdbcTemplate;
    DirContext dirCtx;
    MongoCollection<Document> users;
    XPath xpathEngine;
    org.w3c.dom.Document doc;

    @GET
    @Path("/quarkus")
    public void quarkusQuery(@RestQuery String v) throws Exception {
        // ruleid: java-command-injection
        Runtime.getRuntime().exec("ping -c 1 " + v);
    }

    @Get("/micronaut")
    public void micronautQuery(@QueryValue String v) throws Exception {
        // ruleid: java-command-injection
        Runtime.getRuntime().exec("ping -c 1 " + v);
    }

    @POST
    @Consumes("text/plain")
    public void jaxrsEntity(String v) throws Exception {
        // ruleid: java-command-injection
        Runtime.getRuntime().exec("ping -c 1 " + v);
    }

    public void jaxrsUriInfo(@Context UriInfo info) throws Exception {
        String v = info.getQueryParameters().getFirst("q");
        // ruleid: java-command-injection
        Runtime.getRuntime().exec("ping -c 1 " + v);
    }

    public void micronautRequest(HttpRequest<?> request) throws Exception {
        String v = request.getParameters().get("q");
        // ruleid: java-command-injection
        Runtime.getRuntime().exec("ping -c 1 " + v);
    }

    public void vertxParam(RoutingContext rc) throws Exception {
        String v = rc.request().getParam("q");
        // ruleid: java-command-injection
        Runtime.getRuntime().exec("ping -c 1 " + v);
    }

    public void vertxJsonBody(RoutingContext rc) throws Exception {
        String v = rc.body().asJsonObject().getString("q");
        // ruleid: java-command-injection
        Runtime.getRuntime().exec("ping -c 1 " + v);
    }

    public void vertxLambda(Router router) {
        router.get("/v").handler(ctx -> {
            String v = ctx.request().getParam("q");
            // ruleid: java-command-injection
            Runtime.getRuntime().exec("ping -c 1 " + v);
        });
    }

    public void javalinLambda(Javalin app) {
        app.get("/j", ctx -> {
            String v = ctx.queryParam("q");
            // ruleid: java-command-injection
            Runtime.getRuntime().exec("ping -c 1 " + v);
        });
    }

    public void sparkRoute(Request req) throws Exception {
        String v = req.queryParams("q");
        // ruleid: java-command-injection
        Runtime.getRuntime().exec("ping -c 1 " + v);
    }

    @GET
    @Path("/count")
    public void numericParameter(int v) throws Exception {
        // ok: java-command-injection
        Runtime.getRuntime().exec("ping -c 1 " + v);
    }

    public void configValue(RoutingContext rc, JsonObject config) throws Exception {
        String v = config.getString("q");
        // ok: java-command-injection
        Runtime.getRuntime().exec("ping -c 1 " + v);
    }

    public void uriBuilderIsNotARequest() throws Exception {
        String v = UriComponentsBuilder.fromPath("/a").queryParam("x", "y").build().toString();
        // ok: java-command-injection
        Runtime.getRuntime().exec("ping -c 1 " + v);
    }

    public void vertxNumeric(RoutingContext rc) throws Exception {
        int v = Integer.parseInt(rc.request().getParam("n"));
        // ok: java-command-injection
        Runtime.getRuntime().exec("ping -c 1 " + v);
    }

    public void unannotatedHelper(String v) throws Exception {
        // ok: java-command-injection
        Runtime.getRuntime().exec("ping -c 1 " + v);
    }
}
