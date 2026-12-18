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

// --- Request values a framework binds without a request annotation, messages
// and gRPC requests ---

class PathTraversalUnannotatedController {
    @GetMapping("/export")
    public byte[] unannotatedString(String fileName) throws Exception {
        // ruleid: java-path-traversal
        return java.nio.file.Files.readAllBytes(new File("/srv/export/" + fileName).toPath());
    }

    @PostMapping("/report")
    public byte[] formObject(PathTraversalFlowForm form) throws Exception {
        // ruleid: java-path-traversal
        return java.nio.file.Files.readAllBytes(new File("/srv/report/" + form.getValue()).toPath());
    }

    @PostMapping("/report2")
    public byte[] modelAttribute(@ModelAttribute PathTraversalFlowForm form) throws Exception {
        // ruleid: java-path-traversal
        return java.nio.file.Files.readAllBytes(new File("/srv/report/" + form.getValue()).toPath());
    }

    @GetMapping("/mine")
    public byte[] serverResolved(@AuthenticationPrincipal PathTraversalFlowForm current, java.security.Principal principal) throws Exception {
        // ok: java-path-traversal
        File a = new File("/srv/home/" + current.getValue());
        // ok: java-path-traversal
        return java.nio.file.Files.readAllBytes(new File("/srv/home/" + principal.getName()).toPath());
    }

    public byte[] notAHandler(String fileName) throws Exception {
        // ok: java-path-traversal
        return java.nio.file.Files.readAllBytes(new File("/srv/export/" + fileName).toPath());
    }
}

class PathTraversalListeners {
    @KafkaListener(topics = "exports")
    public void onRecord(String fileName) throws Exception {
        // ruleid: java-path-traversal
        new FileInputStream("/srv/export/" + fileName).close();
    }

    @KafkaListener(topics = "exports")
    public void onConsumerRecord(ConsumerRecord<String, String> record) throws Exception {
        // ruleid: java-path-traversal
        new FileInputStream("/srv/export/" + record.value()).close();
    }

    public void onJms(TextMessage message) throws Exception {
        String name = message.getText();
        // ruleid: java-path-traversal
        new FileInputStream("/srv/export/" + name).close();
    }
}

class PathTraversalGrpcService {
    public void download(DownloadRequest request, StreamObserver<DownloadReply> responseObserver) throws Exception {
        // ruleid: java-path-traversal
        new FileInputStream("/srv/files/" + request.getName()).close();
    }
}

class PathTraversalWebFlux {
    public Object handle(ServerRequest request) throws Exception {
        String name = request.queryParam("name").orElse("a");
        // ruleid: java-path-traversal
        return new FileSystemResource("/srv/files/" + name);
    }

    public Object filter(ServerWebExchange exchange) throws Exception {
        String name = exchange.getRequest().getQueryParams().getFirst("name");
        // ruleid: java-path-traversal
        return new FileSystemResource("/srv/files/" + name);
    }

    public Object struts() throws Exception {
        String name = ServletActionContext.getRequest().getParameter("name");
        // ruleid: java-path-traversal
        return new File("/srv/files/" + name);
    }
}

class PathTraversalCheckedDownload {
    @GetMapping("/common/download")
    public void checkedByProjectMethod(String fileName, HttpServletResponse response) throws Exception {
        if (!PathTraversalChecks.checkAllowDownload(fileName)) {
            throw new IllegalArgumentException("file name not allowed");
        }
        String filePath = "/srv/download/" + fileName;
        // ok: java-path-traversal
        new FileInputStream(filePath).close();
    }

    @GetMapping("/common/download2")
    public void unchecked(String fileName, HttpServletResponse response) throws Exception {
        String filePath = "/srv/download/" + fileName;
        // ruleid: java-path-traversal
        new FileInputStream(filePath).close();
    }
}

class PathTraversalChecks {
    static boolean checkAllowDownload(String resource) {
        return !resource.contains("..");
    }
}

class PathTraversalCheckedVariants {
    @GetMapping("/v1")
    public void checkedStatement(@RequestParam String name) throws Exception {
        PathTraversalChecks.validateFileName(name);
        // ok: java-path-traversal
        new FileInputStream("/srv/" + name).close();
    }

    @GetMapping("/v2")
    public void nullCheckOnly(@RequestParam String name) throws Exception {
        PathTraversalChecks.checkNotNull(name);
        // ruleid: java-path-traversal
        new FileInputStream("/srv/" + name).close();
    }

    @GetMapping("/v3")
    public void cleanedCopy(@RequestParam String name) throws Exception {
        String safe = PathTraversalChecks.sanitizeFileName(name);
        // ok: java-path-traversal
        new FileInputStream("/srv/" + safe).close();
    }
}

// --- Thrift services, REST interfaces, Netty handlers ---

class PathTraversalThriftService implements SnapshotService.Iface {
    public void sendFragment(TSendSnapshotFragmentReq req) throws Exception {
        // ruleid: java-path-traversal
        new FileOutputStream(new File("/srv/snapshots", req.filePath)).close();
    }
}

class PathTraversalResourceImpl implements ExportResource {
    @Override
    public byte[] export(String fileName, long timestamp) throws Exception {
        // ruleid: java-path-traversal
        return java.nio.file.Files.readAllBytes(new File("/srv/export/" + fileName).toPath());
    }

    public byte[] internal(String fileName) throws Exception {
        // ok: java-path-traversal
        return java.nio.file.Files.readAllBytes(new File("/srv/export/" + fileName).toPath());
    }
}

class PathTraversalStartsWith {
    public File notCanonical(HttpServletRequest request) throws Exception {
        String path = request.getParameter("path");
        if (request.getParameter("path").startsWith("/srv/logs")) {
            // ruleid: java-path-traversal
            return new File(request.getParameter("path"));
        }
        return null;
    }

    public File canonical(HttpServletRequest request) throws Exception {
        // ok: java-path-traversal
        File file = new File("/srv/logs", request.getParameter("path"));
        if (!file.getCanonicalPath().startsWith("/srv/logs")) {
            throw new SecurityException("outside base");
        }
        return file;
    }

    public File untypedBase(HttpServletRequest request, java.util.List<Path> roots) throws Exception {
        for (var staticRoot : roots) {
            // ruleid: java-path-traversal
            File candidate = staticRoot.resolve(request.getParameter("path")).toFile();
            if (candidate.exists()) return candidate;
        }
        return null;
    }
}

// --- Optional handed to a lambda, object assembled by a builder ---
class PathTraversalOptionalAndBuilder {
    @GetMapping("/optional")
    public void optional(@RequestParam Optional<String> name) {
        name.ifPresent(n -> {
            // ruleid: java-path-traversal
            new File("/srv/files/" + n).delete();
        });
    }

    @GetMapping("/optional-constant")
    public void optionalConstant(@RequestParam Optional<String> name) {
        name.ifPresent(n -> {
            // ok: java-path-traversal
            new File("/srv/files/latest.txt").delete();
        });
    }

    @GetMapping("/builder")
    public void builder(@RequestParam String name) throws IOException {
        DownloadRequest request = DownloadRequest.builder().target(name).mode("raw").build();
        // ruleid: java-path-traversal
        new FileInputStream("/srv/files/" + request.getTarget()).close();
    }

    @GetMapping("/builder-constant")
    public void builderConstant(@RequestParam String name) throws IOException {
        DownloadRequest request = DownloadRequest.builder().target("report.pdf").mode("raw").build();
        // ok: java-path-traversal
        new FileInputStream("/srv/files/" + request.getTarget()).close();
    }
}

// --- A server-side HttpRequest (Micronaut, Armeria) named without generics ---
class PathTraversalBareHttpRequest {
    public void download(HttpRequest request) throws IOException {
        String name = request.getHeaders().get("X-File");
        // ruleid: java-path-traversal
        new FileInputStream("/srv/files/" + name).close();
    }
}

// --- A path object built only to test its text; a record fetched by class and key ---
class PathTraversalNameTests {
    public void upload(FilePart file) {
        // ok: java-path-traversal
        if (!Paths.get(file.filename()).toString().endsWith(".jar")) {
            throw new IllegalArgumentException("not a jar");
        }
    }

    public void uploadOpened(FilePart file) throws IOException {
        // ruleid: java-path-traversal
        Files.delete(Paths.get(file.filename()));
    }

    @GetMapping("/plugins/{name}/reload")
    public void reload(@PathVariable String name, ExtensionClient client) throws IOException {
        Plugin plugin = client.fetch(Plugin.class, name);
        // ok: java-path-traversal
        Files.readAllBytes(Path.of(plugin.getLoadLocation()));
    }
}

// --- Other ways to name a file ---

class PathTraversalMoreSinks {
    @GetMapping("/fs")
    public byte[] defaultFileSystem(@RequestParam String name) throws IOException {
        // ruleid: java-path-traversal
        return Files.readAllBytes(FileSystems.getDefault().getPath("/srv/data", name));
    }

    @GetMapping("/commons")
    public String commonsIo(@RequestParam String name) throws IOException {
        // ruleid: java-path-traversal
        return FileUtils.readFileToString(FileUtils.getFile("/srv/data", name), "UTF-8");
    }

    @GetMapping("/zip")
    public int archive(@RequestParam String name) throws IOException {
        // ruleid: java-path-traversal
        try (ZipFile zip = new ZipFile("/srv/archives/" + name)) {
            return zip.size();
        }
    }

    @GetMapping("/report")
    public void report(@RequestParam String name, HttpServletResponse response) throws IOException {
        // ok: java-path-traversal
        PrintWriter out = new PrintWriter(response.getOutputStream());
        out.println(name);
    }

    @GetMapping("/fs-fixed")
    public byte[] defaultFileSystemFixed(@RequestParam String name) throws IOException {
        // ok: java-path-traversal
        return Files.readAllBytes(FileSystems.getDefault().getPath("/srv/data", "index.json"));
    }
}

// --- A Thrift service implemented through a derived interface ---

class PathTraversalDerivedThriftService implements ClientRpcServiceWithHandler {
    @Override
    public TStatus handshake(TSyncIdentityInfo info) throws TException {
        // ruleid: java-path-traversal
        new File("/srv/sync/" + info.getPipeName()).mkdirs();
        return new TStatus(200);
    }

    public TStatus local(String pipeName) throws TException {
        // ok: java-path-traversal
        new File("/srv/sync/" + pipeName).mkdirs();
        return new TStatus(200);
    }
}

// --- A path accessor checked by a helper before it is used ---

class PathCheckedAccessor {
    public byte[] download(@RequestBody DownloadRequest request) throws IOException {
        checkFileName(request.getFileName());
        // ok: java-path-traversal
        return Files.readAllBytes(Paths.get("/srv/files", request.getFileName()));
    }

    public byte[] downloadOther(@RequestBody DownloadRequest request) throws IOException {
        checkFileName(request.getFileName());
        // ruleid: java-path-traversal
        return Files.readAllBytes(Paths.get("/srv/files", request.getDirectory()));
    }

    public byte[] downloadNullCheck(@RequestBody DownloadRequest request) throws IOException {
        checkNotNull(request.getFileName());
        // ruleid: java-path-traversal
        return Files.readAllBytes(Paths.get("/srv/files", request.getFileName()));
    }
}

// --- Solon: a @Mapping handler and the request Context ---

@Controller
class SolonFileController {
    @Mapping("/files/read")
    public String read(String name) throws IOException {
        // ruleid: java-path-traversal
        return new String(Files.readAllBytes(Paths.get("/srv/files/" + name)));
    }

    @Mapping("/files/ctx")
    public String readCtx(Context ctx) throws IOException {
        String name = ctx.param("name");
        // ruleid: java-path-traversal
        return new String(Files.readAllBytes(Paths.get("/srv/files/" + name)));
    }

    @Mapping("/files/fixed")
    public String readFixed(Context ctx) throws IOException {
        String lang = ctx.param("lang");
        // ok: java-path-traversal
        return new String(Files.readAllBytes(Paths.get("/srv/files/readme.txt")));
    }
}

class PathExtensionOnly {
    public File tempCopy(@RequestParam MultipartFile upload) throws IOException {
        String ext = FilenameUtils.getExtension(upload.getOriginalFilename());
        // ok: java-path-traversal
        return new File("/tmp/" + UUID.randomUUID() + "." + ext);
    }

    public File tempCopyRaw(@RequestParam MultipartFile upload) throws IOException {
        // ruleid: java-path-traversal
        return new File("/tmp/" + upload.getOriginalFilename());
    }
}
