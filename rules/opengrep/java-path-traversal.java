// Annotated test file for java-path-traversal. Deliberately vulnerable: do not run.
package com.example.files;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import javax.servlet.http.HttpServletRequest;
import org.apache.commons.io.FilenameUtils;
import org.springframework.core.io.FileSystemResource;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.multipart.MultipartFile;

public class FileController {
    private static final String BASE = "/var/app/files";
    private final Path root = Paths.get(BASE);

    @GetMapping("/download")
    public byte[] download(@RequestParam String name) throws IOException {
        // ruleid: java-path-traversal
        return Files.readAllBytes(Paths.get(BASE, name));
    }

    @GetMapping("/files/{name}")
    public FileInputStream open(@PathVariable("name") String name) throws IOException {
        // ruleid: java-path-traversal
        return new FileInputStream(BASE + "/" + name);
    }

    public File child(HttpServletRequest request) {
        String report = request.getParameter("report");
        // ruleid: java-path-traversal
        return new File(new File(BASE), report);
    }

    public void upload(@RequestParam("file") MultipartFile file) throws IOException {
        // ruleid: java-path-traversal
        Path target = root.resolve(file.getOriginalFilename());
        file.transferTo(target);
    }

    public FileSystemResource resource(@RequestParam String path) {
        // ruleid: java-path-traversal
        return new FileSystemResource(path);
    }

    public void write(@RequestParam String log) throws IOException {
        // ruleid: java-path-traversal
        try (FileOutputStream out = new FileOutputStream("/tmp/" + log, true)) {
            out.write(1);
        }
    }

    // --- negatives ---

    public byte[] nameOnly(@RequestParam String name) throws IOException {
        String safe = FilenameUtils.getName(name);
        // ok: java-path-traversal
        return Files.readAllBytes(Paths.get(BASE, safe));
    }

    public byte[] fileName(@RequestParam String name) throws IOException {
        Path safe = Paths.get(name).getFileName();
        // ok: java-path-traversal
        return Files.readAllBytes(root.resolve(safe));
    }

    public byte[] checked(@RequestParam String name) throws IOException {
        // ok: java-path-traversal
        Path p = root.resolve(name).normalize();
        if (!p.startsWith(root)) {
            throw new SecurityException("outside base");
        }
        return Files.readAllBytes(p);
    }

    public byte[] numericId(@RequestParam String id) throws IOException {
        long n = Long.parseLong(id);
        // ok: java-path-traversal
        return Files.readAllBytes(Paths.get(BASE, n + ".pdf"));
    }

    public File fromConfig(String configuredDir) {
        // ok: java-path-traversal
        return new File(configuredDir, "app.log");
    }

    public String displayName(@RequestParam String upload) {
        // ok: java-path-traversal
        return new File(upload).getName();
    }
    public File allowListed(HttpServletRequest request) throws Exception {
        // ok: java-path-traversal
        return SecurityUtil.checkFileAllowList(new File(request.getPathInfo()));
    }

}

// Request inputs of JAX-RS / Quarkus / Micronaut / Vert.x / Javalin / Spark handlers.
class FrameworkSources_java_path_traversal {
    HttpServletResponse resp;
    JdbcTemplate jdbcTemplate;
    DirContext dirCtx;
    MongoCollection<Document> users;
    XPath xpathEngine;
    org.w3c.dom.Document doc;

    @GET
    @Path("/quarkus")
    public void quarkusQuery(@RestQuery String v) throws Exception {
        // ruleid: java-path-traversal
        new FileInputStream("/srv/files/" + v);
    }

    @Get("/micronaut")
    public void micronautQuery(@QueryValue String v) throws Exception {
        // ruleid: java-path-traversal
        new FileInputStream("/srv/files/" + v);
    }

    @POST
    @Consumes("text/plain")
    public void jaxrsEntity(String v) throws Exception {
        // ruleid: java-path-traversal
        new FileInputStream("/srv/files/" + v);
    }

    public void jaxrsUriInfo(@Context UriInfo info) throws Exception {
        String v = info.getQueryParameters().getFirst("q");
        // ruleid: java-path-traversal
        new FileInputStream("/srv/files/" + v);
    }

    public void micronautRequest(HttpRequest<?> request) throws Exception {
        String v = request.getParameters().get("q");
        // ruleid: java-path-traversal
        new FileInputStream("/srv/files/" + v);
    }

    public void vertxParam(RoutingContext rc) throws Exception {
        String v = rc.request().getParam("q");
        // ruleid: java-path-traversal
        new FileInputStream("/srv/files/" + v);
    }

    public void vertxJsonBody(RoutingContext rc) throws Exception {
        String v = rc.body().asJsonObject().getString("q");
        // ruleid: java-path-traversal
        new FileInputStream("/srv/files/" + v);
    }

    public void vertxLambda(Router router) {
        router.get("/v").handler(ctx -> {
            String v = ctx.request().getParam("q");
            // ruleid: java-path-traversal
            new FileInputStream("/srv/files/" + v);
        });
    }

    public void javalinLambda(Javalin app) {
        app.get("/j", ctx -> {
            String v = ctx.queryParam("q");
            // ruleid: java-path-traversal
            new FileInputStream("/srv/files/" + v);
        });
    }

    public void sparkRoute(Request req) throws Exception {
        String v = req.queryParams("q");
        // ruleid: java-path-traversal
        new FileInputStream("/srv/files/" + v);
    }

    @GET
    @Path("/count")
    public void numericParameter(int v) throws Exception {
        // ok: java-path-traversal
        new FileInputStream("/srv/files/" + v);
    }

    public void configValue(RoutingContext rc, JsonObject config) throws Exception {
        String v = config.getString("q");
        // ok: java-path-traversal
        new FileInputStream("/srv/files/" + v);
    }

    public void uriBuilderIsNotARequest() throws Exception {
        String v = UriComponentsBuilder.fromPath("/a").queryParam("x", "y").build().toString();
        // ok: java-path-traversal
        new FileInputStream("/srv/files/" + v);
    }

    public void vertxNumeric(RoutingContext rc) throws Exception {
        int v = Integer.parseInt(rc.request().getParam("n"));
        // ok: java-path-traversal
        new FileInputStream("/srv/files/" + v);
    }

    public void unannotatedHelper(String v) throws Exception {
        // ok: java-path-traversal
        new FileInputStream("/srv/files/" + v);
    }
}

// Fully qualified java.io / java.nio names, request value as the parent directory.
class Extra_java_path_traversal {
    static final String BASE_DIR = "/srv/files/";

    public void fqn(javax.servlet.http.HttpServletRequest request) throws Exception {
        String name = request.getParameter("name");
        // ruleid: java-path-traversal
        java.io.File a = new java.io.File(new java.io.File(BASE_DIR), name);
        // ruleid: java-path-traversal
        java.io.File b = new java.io.File(name, "/Test.txt");
        // ruleid: java-path-traversal
        java.io.InputStream c = new java.io.FileInputStream(BASE_DIR + name);
        // ruleid: java-path-traversal
        java.io.OutputStream d = new java.io.FileOutputStream(BASE_DIR + name, false);
        // ruleid: java-path-traversal
        java.nio.file.Path e = java.nio.file.Paths.get(BASE_DIR + name);
        // ruleid: java-path-traversal
        java.io.InputStream f = java.nio.file.Files.newInputStream(java.nio.file.Path.of(BASE_DIR, name));
        // ruleid: java-path-traversal
        java.io.File g = new java.io.File(new java.net.URI("file", null, "/srv/files/" + name, null, null));
    }

    public void fqnSafe(javax.servlet.http.HttpServletRequest request) throws Exception {
        String name = request.getParameter("name");
        String base = new java.io.File(name).getName();
        // ok: java-path-traversal
        java.io.File a = new java.io.File(new java.io.File(BASE_DIR), base);
        // ok: java-path-traversal
        java.io.File b = new java.io.File(BASE_DIR, "report-" + Integer.parseInt(name) + ".pdf");
        // ok: java-path-traversal
        java.io.InputStream c = new java.io.FileInputStream(new java.io.File(BASE_DIR, "fixed.txt"));
    }

    public void canonicalContainment(javax.servlet.http.HttpServletRequest request) throws Exception {
        String name = request.getParameter("name");
        java.io.File root = new java.io.File(BASE_DIR);
        // ok: java-path-traversal
        java.io.File target = new java.io.File(root, name);
        if (!target.getCanonicalPath().startsWith(root.getCanonicalPath() + java.io.File.separator)) {
            throw new SecurityException("outside of the base directory");
        }
        // ok: java-path-traversal
        java.io.InputStream in = new java.io.FileInputStream(target);
    }
}

// Client file names of upload APIs other than Spring's MultipartFile.
class ExtraUploads_java_path_traversal {
    public void commonsFileUpload(java.util.List<FileItem> items, java.io.File uploadDir) throws Exception {
        for (FileItem item : items) {
            // ruleid: java-path-traversal
            java.io.File target = new java.io.File(uploadDir, item.getName());
            item.write(target);
        }
    }

    public void jersey(FormDataContentDisposition disposition, java.io.InputStream in) throws Exception {
        // ruleid: java-path-traversal
        java.nio.file.Files.copy(in, java.nio.file.Paths.get("/srv/uploads", disposition.getFileName()));
    }

    public void micronaut(CompletedFileUpload upload) throws Exception {
        // ruleid: java-path-traversal
        java.io.File target = new java.io.File("/srv/uploads/" + upload.getFilename());
    }

    public void vertx(FileUpload upload) throws Exception {
        // ruleid: java-path-traversal
        java.io.File target = new java.io.File("/srv/uploads/" + upload.fileName());
    }

    public void commonsFileUploadBaseName(java.util.List<FileItem> items, java.io.File uploadDir) throws Exception {
        for (FileItem item : items) {
            String name = org.apache.commons.io.FilenameUtils.getName(item.getName());
            // ok: java-path-traversal
            java.io.File target = new java.io.File(uploadDir, name);
            item.write(target);
        }
    }

    public void generatedName(java.util.List<FileItem> items, java.io.File uploadDir) throws Exception {
        for (FileItem item : items) {
            // ok: java-path-traversal
            java.io.File target = new java.io.File(uploadDir, java.util.UUID.randomUUID() + ".bin");
            item.write(target);
        }
    }
}

// --- Flows across methods and classes (inter-procedural analysis) ---

@RestController
class PathTraversalFlowController {
    private PathTraversalFlowService service;
    

    @GetMapping("/flow/service")
    public void throughServiceAndDao(@RequestParam String value) throws Exception {
        service.run(value);
    }

    @GetMapping("/flow/lookup-name")
    public void throughMethodNamedLikeALookup(@RequestParam String value) throws Exception {
        PathTraversalFlowRecord record = service.findRecord(value);
        String label = service.getLabelByKey(value);
    }

    @GetMapping("/flow/record-helper")
    public void storedRecordPassedToHelper(@RequestParam String value) throws Exception {
        service.storedRecordPassedToHelper(value);
        service.storedRecordPassedInline(value);
    }

    @PostMapping("/flow/form")
    public void throughFormObject(@RequestBody PathTraversalFlowForm form) throws Exception {
        service.runForm(form);
    }

    @GetMapping("/flow/bean")
    public void beanFilledFromRequest(@RequestParam String value) throws Exception {
        PathTraversalFlowForm form = new PathTraversalFlowForm();
        form.setValue(value);
        // Known limit: the class is in the project and its accessor reads the
        // field without "this.", which the inter-file analysis does not tie to
        // the object. Found without --enable-interfile.
        // todoruleid: java-path-traversal
        new java.io.FileInputStream("/srv/data/" + form.getValue()).close();
    }

    @GetMapping("/flow/built")
    public void valueBuiltByHelper(@RequestParam String value) throws Exception {
        String built = service.decorate(value);
        // ruleid: java-path-traversal
        new java.io.FileInputStream("/srv/data/" + built).close();
    }

    @GetMapping("/flow/constant")
    public void constantReturnedByHelper(@RequestParam String value) throws Exception {
        String fixed = service.fixedFor(value);
        // ok: java-path-traversal
        new java.io.FileInputStream("/srv/data/" + fixed).close();
    }

    @GetMapping("/flow/number")
    public void numberParsedInCallee(@RequestParam String value) throws Exception {
        service.runNumber(value);
    }

    @GetMapping("/flow/record")
    public void storedRecordFromRepository(@RequestParam String value) throws Exception {
        PathTraversalFlowRecord record = service.findRecord(value);
        record.setNote(value);
        // ok: java-path-traversal
        new java.io.FileInputStream("/srv/data/" + record.getLabel()).close();
    }
}

class PathTraversalFlowService {
    private PathTraversalFlowDao dao;
    private PathTraversalFlowRepository repository;
    

    void run(String v) throws Exception {
        dao.exec(v.trim());
    }

    void storedRecordPassedToHelper(String key) throws Exception {
        PathTraversalFlowRecord record = repository.selectRecordByKey(key);
        // ok: java-path-traversal
        new java.io.FileInputStream("/srv/data/" + labelOf(record)).close();
    }

    void storedRecordPassedInline(String key) throws Exception {
        useRecord(repository.findByKey(key));
    }

    private void useRecord(PathTraversalFlowRecord record) throws Exception {
        // ok: java-path-traversal
        new java.io.FileInputStream("/srv/data/" + record.getLabel()).close();
    }

    private String labelOf(PathTraversalFlowRecord record) {
        return record.getLabel();
    }

    PathTraversalFlowRecord findRecord(String key) throws Exception {
        // ruleid: java-path-traversal
        new java.io.FileInputStream("/srv/data/" + key).close();
        return repository.findByKey(key);
    }

    String getLabelByKey(String key) throws Exception {
        // ruleid: java-path-traversal
        new java.io.FileInputStream("/srv/data/" + key).close();
        return repository.findByKey(key).getLabel();
    }

    void runForm(PathTraversalFlowForm form) throws Exception {
        // ruleid: java-path-traversal
        new java.io.FileInputStream("/srv/data/" + form.getValue()).close();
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
        // ok: java-path-traversal
        new java.io.FileInputStream("/srv/data/" + String.valueOf(n)).close();
    }

    void neverCalledWithRequestData(String v) throws Exception {
        // ok: java-path-traversal
        new java.io.FileInputStream("/srv/data/" + v).close();
    }
}

class PathTraversalFlowDao {
    

    void exec(String v) throws Exception {
        // ruleid: java-path-traversal
        new java.io.FileInputStream("/srv/data/" + v).close();
    }
}

interface PathTraversalFlowRepository {
    PathTraversalFlowRecord findByKey(String key);
}

class PathTraversalFlowRecord {
    private String label;

    private String note;

    public String getLabel() {
        return label;
    }

    public void setNote(String note) {
        this.note = note;
    }
}

class PathTraversalFlowForm {
    private String value;

    public String getValue() {
        return value;
    }

    public void setValue(String value) {
        this.value = value;
    }
}
