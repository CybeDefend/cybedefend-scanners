// Annotated test file for java-unsafe-reflection. Deliberately vulnerable: do not run.
package com.example.reflect;

import javax.servlet.http.HttpServletRequest;
import org.springframework.web.bind.annotation.RequestParam;

public class PluginController {
    public Object create(@RequestParam String type) throws Exception {
        // ruleid: java-unsafe-reflection
        Class<?> c = Class.forName("com.example.handlers." + type);
        return c.getDeclaredConstructor().newInstance();
    }

    public Object load(HttpServletRequest req) throws Exception {
        String name = req.getParameter("class");
        // ruleid: java-unsafe-reflection
        return getClass().getClassLoader().loadClass(name);
    }

    public Object ctx(@RequestParam("impl") String impl) throws Exception {
        // ruleid: java-unsafe-reflection
        return Thread.currentThread().getContextClassLoader().loadClass(impl);
    }

    // --- negatives ---

    public Object constant() throws Exception {
        // ok: java-unsafe-reflection
        return Class.forName("org.postgresql.Driver");
    }

    public Object configured(String driverClass) throws Exception {
        // ok: java-unsafe-reflection
        return Class.forName(driverClass);
    }

    public Object allowlisted(@RequestParam String type) throws Exception {
        Class<?> c;
        switch (type) {
            case "csv": c = CsvHandler.class; break;
            default: c = JsonHandler.class;
        }
        // ok: java-unsafe-reflection
        return c.getDeclaredConstructor().newInstance();
    }

    public Object viaBuilder(@RequestParam String module) throws Exception {
        StringBuilder sb = new StringBuilder("com.example.modules.");
        sb.append(module);
        // ruleid: java-unsafe-reflection
        return Class.forName(sb.toString());
    }

}

// Request inputs of JAX-RS / Quarkus / Micronaut / Vert.x / Javalin / Spark handlers.
class FrameworkSources_java_unsafe_reflection {
    HttpServletResponse resp;
    JdbcTemplate jdbcTemplate;
    DirContext dirCtx;
    MongoCollection<Document> users;
    XPath xpathEngine;
    org.w3c.dom.Document doc;

    @GET
    @Path("/quarkus")
    public void quarkusQuery(@RestQuery String v) throws Exception {
        // ruleid: java-unsafe-reflection
        Class.forName("com.example.handlers." + v);
    }

    @Get("/micronaut")
    public void micronautQuery(@QueryValue String v) throws Exception {
        // ruleid: java-unsafe-reflection
        Class.forName("com.example.handlers." + v);
    }

    @POST
    @Consumes("text/plain")
    public void jaxrsEntity(String v) throws Exception {
        // ruleid: java-unsafe-reflection
        Class.forName("com.example.handlers." + v);
    }

    public void jaxrsUriInfo(@Context UriInfo info) throws Exception {
        String v = info.getQueryParameters().getFirst("q");
        // ruleid: java-unsafe-reflection
        Class.forName("com.example.handlers." + v);
    }

    public void micronautRequest(HttpRequest<?> request) throws Exception {
        String v = request.getParameters().get("q");
        // ruleid: java-unsafe-reflection
        Class.forName("com.example.handlers." + v);
    }

    public void vertxParam(RoutingContext rc) throws Exception {
        String v = rc.request().getParam("q");
        // ruleid: java-unsafe-reflection
        Class.forName("com.example.handlers." + v);
    }

    public void vertxJsonBody(RoutingContext rc) throws Exception {
        String v = rc.body().asJsonObject().getString("q");
        // ruleid: java-unsafe-reflection
        Class.forName("com.example.handlers." + v);
    }

    public void vertxLambda(Router router) {
        router.get("/v").handler(ctx -> {
            String v = ctx.request().getParam("q");
            // ruleid: java-unsafe-reflection
            Class.forName("com.example.handlers." + v);
        });
    }

    public void javalinLambda(Javalin app) {
        app.get("/j", ctx -> {
            String v = ctx.queryParam("q");
            // ruleid: java-unsafe-reflection
            Class.forName("com.example.handlers." + v);
        });
    }

    public void sparkRoute(Request req) throws Exception {
        String v = req.queryParams("q");
        // ruleid: java-unsafe-reflection
        Class.forName("com.example.handlers." + v);
    }

    @GET
    @Path("/count")
    public void numericParameter(int v) throws Exception {
        // ok: java-unsafe-reflection
        Class.forName("com.example.handlers." + v);
    }

    public void configValue(RoutingContext rc, JsonObject config) throws Exception {
        String v = config.getString("q");
        // ok: java-unsafe-reflection
        Class.forName("com.example.handlers." + v);
    }

    public void uriBuilderIsNotARequest() throws Exception {
        String v = UriComponentsBuilder.fromPath("/a").queryParam("x", "y").build().toString();
        // ok: java-unsafe-reflection
        Class.forName("com.example.handlers." + v);
    }

    public void vertxNumeric(RoutingContext rc) throws Exception {
        int v = Integer.parseInt(rc.request().getParam("n"));
        // ok: java-unsafe-reflection
        Class.forName("com.example.handlers." + v);
    }

    public void unannotatedHelper(String v) throws Exception {
        // ok: java-unsafe-reflection
        Class.forName("com.example.handlers." + v);
    }
}

// Adversarial cases (fully qualified names, look-alikes, safe twins).
class Extra_java_unsafe_reflection {
    static final java.util.Map<String, String> HANDLERS = java.util.Map.of("csv", "com.example.CsvHandler");

    void load(javax.servlet.http.HttpServletRequest req) throws Exception {
        String c = req.getParameter("c");
        // ruleid: java-unsafe-reflection
        Object o = Class.forName(c).getDeclaredConstructor().newInstance();
        // ruleid: java-unsafe-reflection
        Class<?> k = Thread.currentThread().getContextClassLoader().loadClass(c);
        // ok: java-unsafe-reflection
        Object s = Class.forName(HANDLERS.get(c)).getDeclaredConstructor().newInstance();
        // ok: java-unsafe-reflection
        Class<?> fixed = Class.forName("com.example.CsvHandler");
    }
}

// --- Flows across methods and classes (inter-procedural analysis) ---

@RestController
class UnsafeReflectionFlowController {
    private UnsafeReflectionFlowService service;
    

    @GetMapping("/flow/service")
    public void throughServiceAndDao(@RequestParam String value) throws Exception {
        service.run(value);
    }

    @GetMapping("/flow/lookup-name")
    public void throughMethodNamedLikeALookup(@RequestParam String value) throws Exception {
        UnsafeReflectionFlowRecord record = service.findRecord(value);
        String label = service.getLabelByKey(value);
    }

    @GetMapping("/flow/record-helper")
    public void storedRecordPassedToHelper(@RequestParam String value) throws Exception {
        service.storedRecordPassedToHelper(value);
        service.storedRecordPassedInline(value);
    }

    @PostMapping("/flow/form")
    public void throughFormObject(@RequestBody UnsafeReflectionFlowForm form) throws Exception {
        service.runForm(form);
    }

    @GetMapping("/flow/bean")
    public void beanFilledFromRequest(@RequestParam String value) throws Exception {
        UnsafeReflectionFlowForm form = new UnsafeReflectionFlowForm();
        form.setValue(value);
        // Known limit: the class is in the project and its accessor reads the
        // field without "this.", which the inter-file analysis does not tie to
        // the object. Found without --enable-interfile.
        // todoruleid: java-unsafe-reflection
        Class.forName(form.getValue());
    }

    @GetMapping("/flow/built")
    public void valueBuiltByHelper(@RequestParam String value) throws Exception {
        String built = service.decorate(value);
        // ruleid: java-unsafe-reflection
        Class.forName(built);
    }

    @GetMapping("/flow/constant")
    public void constantReturnedByHelper(@RequestParam String value) throws Exception {
        String fixed = service.fixedFor(value);
        // ok: java-unsafe-reflection
        Class.forName(fixed);
    }

    @GetMapping("/flow/number")
    public void numberParsedInCallee(@RequestParam String value) throws Exception {
        service.runNumber(value);
    }

    @GetMapping("/flow/record")
    public void storedRecordFromRepository(@RequestParam String value) throws Exception {
        UnsafeReflectionFlowRecord record = service.findRecord(value);
        record.setNote(value);
        // todook: java-unsafe-reflection
        Class.forName(record.getLabel());
    }
}

class UnsafeReflectionFlowService {
    private UnsafeReflectionFlowDao dao;
    private UnsafeReflectionFlowRepository repository;
    

    void run(String v) throws Exception {
        dao.exec(v.trim());
    }

    void storedRecordPassedToHelper(String key) throws Exception {
        UnsafeReflectionFlowRecord record = repository.selectRecordByKey(key);
        // todook: java-unsafe-reflection
        Class.forName(labelOf(record));
    }

    void storedRecordPassedInline(String key) throws Exception {
        useRecord(repository.findByKey(key));
    }

    private void useRecord(UnsafeReflectionFlowRecord record) throws Exception {
        // todook: java-unsafe-reflection
        Class.forName(record.getLabel());
    }

    private String labelOf(UnsafeReflectionFlowRecord record) {
        return record.getLabel();
    }

    UnsafeReflectionFlowRecord findRecord(String key) throws Exception {
        // ruleid: java-unsafe-reflection
        Class.forName(key);
        return repository.findByKey(key);
    }

    String getLabelByKey(String key) throws Exception {
        // ruleid: java-unsafe-reflection
        Class.forName(key);
        return repository.findByKey(key).getLabel();
    }

    void runForm(UnsafeReflectionFlowForm form) throws Exception {
        // ruleid: java-unsafe-reflection
        Class.forName(form.getValue());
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
        // ok: java-unsafe-reflection
        Class.forName(String.valueOf(n));
    }

    void neverCalledWithRequestData(String v) throws Exception {
        // ok: java-unsafe-reflection
        Class.forName(v);
    }
}

class UnsafeReflectionFlowDao {
    

    void exec(String v) throws Exception {
        // ruleid: java-unsafe-reflection
        Class.forName(v);
    }
}

interface UnsafeReflectionFlowRepository {
    UnsafeReflectionFlowRecord findByKey(String key);
}

class UnsafeReflectionFlowRecord {
    private String label;

    private String note;

    public String getLabel() {
        return label;
    }

    public void setNote(String note) {
        this.note = note;
    }
}

class UnsafeReflectionFlowForm {
    private String value;

    public String getValue() {
        return value;
    }

    public void setValue(String value) {
        this.value = value;
    }
}

// --- A class loader reached through a field of another object ---
class UnsafeReflectionPluginLoader {
    public Object describe(HttpServletRequest req, PluginHost host) throws Exception {
        String name = req.getParameter("stapler-class");
        // ruleid: java-unsafe-reflection
        return host.getPluginManager().uberClassLoader.loadClass(name);
    }

    public Object fixedName(PluginHost host) throws Exception {
        // ok: java-unsafe-reflection
        return host.getPluginManager().uberClassLoader.loadClass("com.example.Step");
    }
}
