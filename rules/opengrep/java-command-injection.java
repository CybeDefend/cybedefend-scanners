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

    // --- Shell chosen per operating system, list built with add(), environment ---

    public void shellFlagInVariables(HttpServletRequest req) throws Exception {
        String name = req.getParameter("name");
        String sh;
        String flag;
        if (System.getProperty("os.name").contains("Windows")) {
            sh = "cmd.exe";
            flag = "/c";
        } else {
            sh = "sh";
            flag = "-c";
        }
        // ruleid: java-command-injection
        String[] argv = {sh, flag, "echo " + name};
        Runtime.getRuntime().exec(argv);
    }

    public void shellFlagSameBlock(HttpServletRequest req) throws Exception {
        String name = req.getParameter("name");
        String flag = "-c";
        // ruleid: java-command-injection
        new ProcessBuilder("/bin/bash", flag, "id " + name).start();
    }

    public void shellArrayDeclaration(HttpServletRequest req) throws Exception {
        String name = req.getParameter("name");
        // ruleid: java-command-injection
        String[] argv = {"sh", "-c", "echo " + name};
        Runtime.getRuntime().exec(argv);
    }

    public void shellListWithAdd(HttpServletRequest req) throws Exception {
        String name = req.getParameter("name");
        java.util.List<String> argv = new java.util.ArrayList<String>();
        if (System.getProperty("os.name").indexOf("Windows") != -1) {
            argv.add("cmd.exe");
            argv.add("/c");
        } else {
            argv.add("sh");
            argv.add("-c");
        }
        // ruleid: java-command-injection
        argv.add("echo " + name);
        new ProcessBuilder(argv).start();
    }

    public void shellListFlat(HttpServletRequest req) throws Exception {
        String name = req.getParameter("name");
        java.util.List<String> argv = new java.util.ArrayList<>();
        argv.add("bash");
        argv.add("-c");
        // ruleid: java-command-injection
        argv.add(name);
        ProcessBuilder pb = new ProcessBuilder();
        pb.command(argv);
    }

    public void environmentArray(HttpServletRequest req) throws Exception {
        String[] env = {req.getParameter("env")};
        // ruleid: java-command-injection
        Runtime.getRuntime().exec("report.sh", env);
    }

    public void environmentArrayWithDir(HttpServletRequest req) throws Exception {
        String[] env = {req.getHeader("X-Env")};
        Runtime rt = Runtime.getRuntime();
        // ruleid: java-command-injection
        rt.exec(new String[] {"report.sh"}, env, new java.io.File("/srv"));
    }

    public void listWithoutShell(HttpServletRequest req) throws Exception {
        String name = req.getParameter("name");
        java.util.List<String> argv = new java.util.ArrayList<>();
        argv.add("wc");
        argv.add("-l");
        // ok: java-command-injection
        argv.add(name);
        java.util.List<String> other = new java.util.ArrayList<>();
        other.add("-c");
        new ProcessBuilder(argv).start();
    }

    public void flagVariableNotShell(HttpServletRequest req) throws Exception {
        String name = req.getParameter("name");
        String flag = "--count";
        // ok: java-command-injection
        String[] argv = {"grep", flag, name};
        Runtime.getRuntime().exec(argv);
    }

    public void constantEnvironment(HttpServletRequest req) throws Exception {
        String[] env = {"LANG=C"};
        // ok: java-command-injection
        Runtime.getRuntime().exec("report.sh", env);
    }

    public void nullEnvironment(HttpServletRequest req) throws Exception {
        String name = req.getParameter("name");
        // ok: java-command-injection
        Runtime.getRuntime().exec(new String[] {"wc", "-l", name}, null, new java.io.File("/srv"));
    }
}

// --- Flows across methods and classes (inter-procedural analysis) ---

@RestController
class CommandInjectionFlowController {
    private CommandInjectionFlowService service;
    

    @GetMapping("/flow/service")
    public void throughServiceAndDao(@RequestParam String value) throws Exception {
        service.run(value);
    }

    @GetMapping("/flow/lookup-name")
    public void throughMethodNamedLikeALookup(@RequestParam String value) throws Exception {
        CommandInjectionFlowRecord record = service.findRecord(value);
        String label = service.getLabelByKey(value);
    }

    @GetMapping("/flow/record-helper")
    public void storedRecordPassedToHelper(@RequestParam String value) throws Exception {
        service.storedRecordPassedToHelper(value);
        service.storedRecordPassedInline(value);
    }

    @PostMapping("/flow/form")
    public void throughFormObject(@RequestBody CommandInjectionFlowForm form) throws Exception {
        service.runForm(form);
    }

    @GetMapping("/flow/bean")
    public void beanFilledFromRequest(@RequestParam String value) throws Exception {
        CommandInjectionFlowForm form = new CommandInjectionFlowForm();
        form.setValue(value);
        // Known limit: the class is in the project and its accessor reads the
        // field without "this.", which the inter-file analysis does not tie to
        // the object. Found without --enable-interfile.
        // todoruleid: java-command-injection
        Runtime.getRuntime().exec("ping -c 1 " + form.getValue());
    }

    @GetMapping("/flow/built")
    public void valueBuiltByHelper(@RequestParam String value) throws Exception {
        String built = service.decorate(value);
        // ruleid: java-command-injection
        Runtime.getRuntime().exec("ping -c 1 " + built);
    }

    @GetMapping("/flow/constant")
    public void constantReturnedByHelper(@RequestParam String value) throws Exception {
        String fixed = service.fixedFor(value);
        // ok: java-command-injection
        Runtime.getRuntime().exec("ping -c 1 " + fixed);
    }

    @GetMapping("/flow/number")
    public void numberParsedInCallee(@RequestParam String value) throws Exception {
        service.runNumber(value);
    }

    @GetMapping("/flow/record")
    public void storedRecordFromRepository(@RequestParam String value) throws Exception {
        CommandInjectionFlowRecord record = service.findRecord(value);
        record.setNote(value);
        // ok: java-command-injection
        Runtime.getRuntime().exec("ping -c 1 " + record.getLabel());
    }
}

class CommandInjectionFlowService {
    private CommandInjectionFlowDao dao;
    private CommandInjectionFlowRepository repository;
    

    void run(String v) throws Exception {
        dao.exec(v.trim());
    }

    void storedRecordPassedToHelper(String key) throws Exception {
        CommandInjectionFlowRecord record = repository.selectRecordByKey(key);
        // ok: java-command-injection
        Runtime.getRuntime().exec("ping -c 1 " + labelOf(record));
    }

    void storedRecordPassedInline(String key) throws Exception {
        useRecord(repository.findByKey(key));
    }

    private void useRecord(CommandInjectionFlowRecord record) throws Exception {
        // ok: java-command-injection
        Runtime.getRuntime().exec("ping -c 1 " + record.getLabel());
    }

    private String labelOf(CommandInjectionFlowRecord record) {
        return record.getLabel();
    }

    CommandInjectionFlowRecord findRecord(String key) throws Exception {
        // ruleid: java-command-injection
        Runtime.getRuntime().exec("ping -c 1 " + key);
        return repository.findByKey(key);
    }

    String getLabelByKey(String key) throws Exception {
        // ruleid: java-command-injection
        Runtime.getRuntime().exec("ping -c 1 " + key);
        return repository.findByKey(key).getLabel();
    }

    void runForm(CommandInjectionFlowForm form) throws Exception {
        // ruleid: java-command-injection
        Runtime.getRuntime().exec("ping -c 1 " + form.getValue());
        String copy = form.getValue();
        dao.exec(copy);
    }

    String decorate(String v) {
        return v + "-suffix";
    }

    String fixedFor(String v) {
        return "constant";
    }

    void runNumber(String v) throws Exception {
        int n = Integer.parseInt(v);
        // ok: java-command-injection
        Runtime.getRuntime().exec("ping -c 1 " + String.valueOf(n));
    }

    void neverCalledWithRequestData(String v) throws Exception {
        // ok: java-command-injection
        Runtime.getRuntime().exec("ping -c 1 " + v);
    }
}

class CommandInjectionFlowDao {
    

    void exec(String v) throws Exception {
        // ruleid: java-command-injection
        Runtime.getRuntime().exec("ping -c 1 " + v);
    }
}

interface CommandInjectionFlowRepository {
    CommandInjectionFlowRecord findByKey(String key);
}

class CommandInjectionFlowRecord {
    private String label;

    private String note;

    public String getLabel() {
        return label;
    }

    public void setNote(String note) {
        this.note = note;
    }
}

class CommandInjectionFlowForm {
    private String value;

    public String getValue() {
        return value;
    }

    public void setValue(String value) {
        this.value = value;
    }
}

// --- A command list built by a chained builder ---
class CommandInjectionChainedBuilder {
    public void run(@RequestParam String args) throws Exception {
        // ruleid: java-command-injection
        java.util.List<String> cmd = ImmutableList.<String>builder().add("bash").add("-c").add("tool " + args).build();
        new ProcessBuilder(cmd).start();
    }

    public void fixed() throws Exception {
        // ok: java-command-injection
        java.util.List<String> cmd = ImmutableList.<String>builder().add("bash").add("-c").add("tool --version").build();
        new ProcessBuilder(cmd).start();
    }
}

// --- The value went through a filter of the project ---
class CommandInjectionFiltered {
    public String list(@RequestParam String filepath) throws Exception {
        String filtered = SecurityUtil.cmdFilter(filepath);
        if (filtered == null) {
            return "refused";
        }
        // ok: java-command-injection
        String[] cmdList = new String[]{"sh", "-c", "ls -la " + filtered};
        return new String(new ProcessBuilder(cmdList).start().getInputStream().readAllBytes());
    }

    public String listHtmlEscaped(@RequestParam String filepath) throws Exception {
        String escaped = HtmlUtils.htmlEscape(filepath);
        // ruleid: java-command-injection
        String[] cmdList = new String[]{"sh", "-c", "ls -la " + escaped};
        return new String(new ProcessBuilder(cmdList).start().getInputStream().readAllBytes());
    }

    public String listStream(@RequestParam List<String> names) throws Exception {
        String joined = names.stream().filter(n -> !n.isEmpty()).collect(Collectors.joining(" "));
        // ruleid: java-command-injection
        String[] cmdList = new String[]{"sh", "-c", "ls -la " + joined};
        return new String(new ProcessBuilder(cmdList).start().getInputStream().readAllBytes());
    }
}

// --- zt-exec and plexus-utils ---

class CommandInjectionOtherLaunchers {
    @GetMapping("/zt")
    public String ztExec(@RequestParam String tool) throws Exception {
        // ruleid: java-command-injection
        return new ProcessExecutor().command(tool, "--version").readOutput(true).execute().outputUTF8();
    }

    @GetMapping("/zt-split")
    public String ztExecSplit(@RequestParam String line) throws Exception {
        // ruleid: java-command-injection
        return new ProcessExecutor().commandSplit(line).readOutput(true).execute().outputUTF8();
    }

    @GetMapping("/zt-fixed")
    public String ztExecFixed(@RequestParam String label) throws Exception {
        // ok: java-command-injection
        return new ProcessExecutor().command("/usr/bin/uptime").readOutput(true).execute().outputUTF8();
    }
}
