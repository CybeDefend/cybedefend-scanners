// Annotated test file for java-ssrf. Deliberately vulnerable: do not run.
package com.example.ssrf;

import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URI;
import java.net.URL;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.nio.charset.StandardCharsets;
import javax.servlet.http.HttpServletRequest;
import org.apache.http.client.methods.HttpGet;
import org.jsoup.Jsoup;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.client.RestTemplate;
import org.springframework.web.reactive.function.client.WebClient;

public class FetchController {
    private RestTemplate restTemplate;
    private WebClient webClient;
    private static final String API = "https://api.example.com/";

    @GetMapping("/fetch")
    public InputStream fetch(@RequestParam String url) throws Exception {
        // ruleid: java-ssrf
        return new URL(url).openStream();
    }

    @GetMapping("/proxy")
    public String proxy(@RequestParam("target") String target) {
        // ruleid: java-ssrf
        return restTemplate.getForObject(target, String.class);
    }

    public Object conn(HttpServletRequest req) throws Exception {
        URL u = new URL(req.getParameter("callback"));
        // ruleid: java-ssrf
        HttpURLConnection c = (HttpURLConnection) u.openConnection();
        return c.getResponseCode();
    }

    public Object webclient(@RequestParam String host) {
        // ruleid: java-ssrf
        return webClient.get().uri("http://" + host + "/status").retrieve();
    }

    public Object javaClient(@RequestParam String endpoint) throws Exception {
        // ruleid: java-ssrf
        HttpRequest r = HttpRequest.newBuilder(URI.create(endpoint)).build();
        return HttpClient.newHttpClient().send(r, null);
    }

    public Object apache(@RequestParam String image) {
        // ruleid: java-ssrf
        return new HttpGet(image);
    }

    public Object jsoup(@RequestParam String page) throws Exception {
        // ruleid: java-ssrf
        return Jsoup.connect(page).get();
    }

    // --- negatives ---

    public String fixedHost(@RequestParam String id) {
        // ok: java-ssrf
        return restTemplate.getForObject("https://api.example.com/users/" + id, String.class);
    }

    public String templateVars(@RequestParam String id) {
        // ok: java-ssrf
        return restTemplate.getForObject("https://api.example.com/users/{id}", String.class, id);
    }

    public String formatted(@RequestParam String q) {
        // ok: java-ssrf
        return restTemplate.getForObject(String.format("https://search.example.com/q?term=%s", q), String.class);
    }

    public InputStream encodedQuery(@RequestParam String q) throws Exception {
        String enc = URLEncoder.encode(q, StandardCharsets.UTF_8);
        // ok: java-ssrf
        return new URL(API + "search?q=" + enc).openStream();
    }

    public InputStream configured(String configuredUrl) throws Exception {
        // ok: java-ssrf
        return new URL(configuredUrl).openStream();
    }

    public String constant() {
        // ok: java-ssrf
        return restTemplate.getForObject("https://status.example.com/health", String.class);
    }
}

// Request inputs of JAX-RS / Quarkus / Micronaut / Vert.x / Javalin / Spark handlers.
class FrameworkSources_java_ssrf {
    HttpServletResponse resp;
    JdbcTemplate jdbcTemplate;
    DirContext dirCtx;
    MongoCollection<Document> users;
    XPath xpathEngine;
    org.w3c.dom.Document doc;

    @GET
    @Path("/quarkus")
    public void quarkusQuery(@RestQuery String v) throws Exception {
        // ruleid: java-ssrf
        new URL(v).openStream();
    }

    @Get("/micronaut")
    public void micronautQuery(@QueryValue String v) throws Exception {
        // ruleid: java-ssrf
        new URL(v).openStream();
    }

    @POST
    @Consumes("text/plain")
    public void jaxrsEntity(String v) throws Exception {
        // ruleid: java-ssrf
        new URL(v).openStream();
    }

    public void jaxrsUriInfo(@Context UriInfo info) throws Exception {
        String v = info.getQueryParameters().getFirst("q");
        // ruleid: java-ssrf
        new URL(v).openStream();
    }

    public void micronautRequest(HttpRequest<?> request) throws Exception {
        String v = request.getParameters().get("q");
        // ruleid: java-ssrf
        new URL(v).openStream();
    }

    public void vertxParam(RoutingContext rc) throws Exception {
        String v = rc.request().getParam("q");
        // ruleid: java-ssrf
        new URL(v).openStream();
    }

    public void vertxJsonBody(RoutingContext rc) throws Exception {
        String v = rc.body().asJsonObject().getString("q");
        // ruleid: java-ssrf
        new URL(v).openStream();
    }

    public void vertxLambda(Router router) {
        router.get("/v").handler(ctx -> {
            String v = ctx.request().getParam("q");
            // ruleid: java-ssrf
            new URL(v).openStream();
        });
    }

    public void javalinLambda(Javalin app) {
        app.get("/j", ctx -> {
            String v = ctx.queryParam("q");
            // ruleid: java-ssrf
            new URL(v).openStream();
        });
    }

    public void sparkRoute(Request req) throws Exception {
        String v = req.queryParams("q");
        // ruleid: java-ssrf
        new URL(v).openStream();
    }

    @GET
    @Path("/count")
    public void numericParameter(int v) throws Exception {
        // ok: java-ssrf
        new URL(v).openStream();
    }

    public void configValue(RoutingContext rc, JsonObject config) throws Exception {
        String v = config.getString("q");
        // ok: java-ssrf
        new URL(v).openStream();
    }

    public void uriBuilderIsNotARequest() throws Exception {
        String v = UriComponentsBuilder.fromPath("/a").queryParam("x", "y").build().toString();
        // ok: java-ssrf
        new URL(v).openStream();
    }

    public void vertxNumeric(RoutingContext rc) throws Exception {
        int v = Integer.parseInt(rc.request().getParam("n"));
        // ok: java-ssrf
        new URL(v).openStream();
    }

    public void unannotatedHelper(String v) throws Exception {
        // ok: java-ssrf
        new URL(v).openStream();
    }
}

// Outbound clients of JAX-RS, Micronaut and Vert.x.
class FrameworkClients {
    @GET
    public String jaxrs(@QueryParam("url") String url) {
        Client client = ClientBuilder.newClient();
        // ruleid: java-ssrf
        return client.target(url).request().get(String.class);
    }

    @Get("/fetch")
    public String micronaut(@QueryValue String url, HttpClient http) {
        // ruleid: java-ssrf
        return http.toBlocking().retrieve(HttpRequest.GET(url));
    }

    public void vertx(RoutingContext rc, WebClient client) {
        String target = rc.request().getParam("target");
        // ruleid: java-ssrf
        client.getAbs(target).send(ar -> rc.response().end("done"));
    }

    public String jaxrsFixed(@QueryParam("id") String id) {
        Client client = ClientBuilder.newClient();
        // ok: java-ssrf
        return client.target("https://api.example.com/items").path(id).request().get(String.class);
    }

    public void vertxRelative(RoutingContext rc, WebClient client) {
        // ok: java-ssrf
        client.get(443, "api.example.com", "/status").send(ar -> rc.response().end("done"));
    }
}

// Fully qualified names, URL objects handed to helpers that fetch them, host allowlists.
class Extra_java_ssrf {
    static final java.util.Set<String> ALLOWED_HOSTS = java.util.Set.of("api.example.com", "cdn.example.com");

    public void fqn(javax.servlet.http.HttpServletRequest request) throws Exception {
        String target = request.getParameter("url");
        // ruleid: java-ssrf
        java.io.InputStream a = new java.net.URL(target).openStream();
        java.net.URL u = new java.net.URL(target);
        // ruleid: java-ssrf
        java.net.HttpURLConnection c = (java.net.HttpURLConnection) u.openConnection();
        // ruleid: java-ssrf
        java.net.URLConnection d = java.net.URI.create(target).toURL().openConnection();
    }

    public void urlHandedToFetcher(HttpServletRequest request) throws Exception {
        String target = request.getParameter("url");
        // ruleid: java-ssrf
        java.awt.image.BufferedImage img = javax.imageio.ImageIO.read(new URL(target));
        // ruleid: java-ssrf
        String body = IOUtils.toString(new URL(target), java.nio.charset.StandardCharsets.UTF_8);
        // ruleid: java-ssrf
        FileUtils.copyURLToFile(new URL(target), new java.io.File("/tmp/download.bin"));
        // ruleid: java-ssrf
        org.springframework.core.io.Resource r = new UrlResource(target);
    }

    public void httpClients(HttpServletRequest request, RestTemplate restTemplate, OkHttpClient ok) throws Exception {
        String target = request.getParameter("url");
        // ruleid: java-ssrf
        restTemplate.exchange(target, HttpMethod.GET, null, String.class);
        // ruleid: java-ssrf
        restTemplate.getForEntity(java.net.URI.create(target), String.class);
        // ruleid: java-ssrf
        okhttp3.Request req = new okhttp3.Request.Builder().url(target).build();
        // ruleid: java-ssrf
        org.apache.http.client.methods.HttpGet get = new org.apache.http.client.methods.HttpGet(target);
        // ruleid: java-ssrf
        HttpUriRequest post = new HttpPost(java.net.URI.create(target));
    }

    public void hostAllowlist(HttpServletRequest request) throws Exception {
        java.net.URL u = new java.net.URL(request.getParameter("url"));
        if (!ALLOWED_HOSTS.contains(u.getHost())) {
            throw new IllegalArgumentException("host not allowed");
        }
        // ok: java-ssrf
        java.io.InputStream in = u.openStream();
    }

    public void hostEquals(HttpServletRequest request) throws Exception {
        java.net.URI uri = java.net.URI.create(request.getParameter("url"));
        if ("api.example.com".equals(uri.getHost()) && "https".equals(uri.getScheme())) {
            // ok: java-ssrf
            java.io.InputStream in = uri.toURL().openStream();
        }
    }

    public void pathOnly(HttpServletRequest request, RestTemplate restTemplate) {
        String id = request.getParameter("id");
        // ok: java-ssrf
        restTemplate.getForObject("https://api.example.com/items/" + id, String.class);
        // ok: java-ssrf
        restTemplate.getForObject("https://api.example.com/items/{id}", String.class, id);
        java.net.URI built = UriComponentsBuilder.fromHttpUrl("https://api.example.com").path("/items/{id}").build(id);
        // ok: java-ssrf
        restTemplate.getForObject(built, String.class);
    }

    public void lookAlike(HttpServletRequest request, Navigator nav, Catalog catalog) {
        String target = request.getParameter("url");
        // ok: java-ssrf
        nav.url(target);
        // ok: java-ssrf
        catalog.target(target);
    }

    public void validatedBeforeFetch(HttpServletRequest request, UrlRules rules) throws Exception {
        String target = request.getParameter("url");
        rules.validate(target);
        // ok: java-ssrf
        java.io.InputStream in = new java.net.URL(target).openStream();
    }

    public void nullCheckIsNotValidation(HttpServletRequest request) throws Exception {
        String target = request.getParameter("url");
        if (target == null || target.isEmpty()) {
            return;
        }
        // ruleid: java-ssrf
        java.io.InputStream in = new java.net.URL(target).openStream();
    }
}

// --- Flows across methods and classes (inter-procedural analysis) ---

@RestController
class SsrfFlowController {
    private SsrfFlowService service;
    

    @GetMapping("/flow/service")
    public void throughServiceAndDao(@RequestParam String value) throws Exception {
        service.run(value);
    }

    @GetMapping("/flow/lookup-name")
    public void throughMethodNamedLikeALookup(@RequestParam String value) throws Exception {
        SsrfFlowRecord record = service.findRecord(value);
        String label = service.getLabelByKey(value);
    }

    @GetMapping("/flow/record-helper")
    public void storedRecordPassedToHelper(@RequestParam String value) throws Exception {
        service.storedRecordPassedToHelper(value);
        service.storedRecordPassedInline(value);
    }

    @PostMapping("/flow/form")
    public void throughFormObject(@RequestBody SsrfFlowForm form) throws Exception {
        service.runForm(form);
    }

    @GetMapping("/flow/bean")
    public void beanFilledFromRequest(@RequestParam String value) throws Exception {
        SsrfFlowForm form = new SsrfFlowForm();
        form.setValue(value);
        // Known limit: the class is in the project and its accessor reads the
        // field without "this.", which the inter-file analysis does not tie to
        // the object. Found without --enable-interfile.
        // todoruleid: java-ssrf
        new java.net.URL(form.getValue()).openStream().close();
    }

    @GetMapping("/flow/built")
    public void valueBuiltByHelper(@RequestParam String value) throws Exception {
        String built = service.decorate(value);
        // ruleid: java-ssrf
        new java.net.URL(built).openStream().close();
    }

    @GetMapping("/flow/constant")
    public void constantReturnedByHelper(@RequestParam String value) throws Exception {
        String fixed = service.fixedFor(value);
        // ok: java-ssrf
        new java.net.URL(fixed).openStream().close();
    }

    @GetMapping("/flow/number")
    public void numberParsedInCallee(@RequestParam String value) throws Exception {
        service.runNumber(value);
    }

    @GetMapping("/flow/record")
    public void storedRecordFromRepository(@RequestParam String value) throws Exception {
        SsrfFlowRecord record = service.findRecord(value);
        record.setNote(value);
        // ok: java-ssrf
        new java.net.URL(record.getLabel()).openStream().close();
    }
}

class SsrfFlowService {
    private SsrfFlowDao dao;
    private SsrfFlowRepository repository;
    

    void run(String v) throws Exception {
        dao.exec(v.trim());
    }

    void storedRecordPassedToHelper(String key) throws Exception {
        SsrfFlowRecord record = repository.selectRecordByKey(key);
        // ok: java-ssrf
        new java.net.URL(labelOf(record)).openStream().close();
    }

    void storedRecordPassedInline(String key) throws Exception {
        useRecord(repository.findByKey(key));
    }

    private void useRecord(SsrfFlowRecord record) throws Exception {
        // ok: java-ssrf
        new java.net.URL(record.getLabel()).openStream().close();
    }

    private String labelOf(SsrfFlowRecord record) {
        return record.getLabel();
    }

    SsrfFlowRecord findRecord(String key) throws Exception {
        // ruleid: java-ssrf
        new java.net.URL(key).openStream().close();
        return repository.findByKey(key);
    }

    String getLabelByKey(String key) throws Exception {
        // ruleid: java-ssrf
        new java.net.URL(key).openStream().close();
        return repository.findByKey(key).getLabel();
    }

    void runForm(SsrfFlowForm form) throws Exception {
        // ruleid: java-ssrf
        new java.net.URL(form.getValue()).openStream().close();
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
        // ok: java-ssrf
        new java.net.URL(String.valueOf(n)).openStream().close();
    }

    void neverCalledWithRequestData(String v) throws Exception {
        // ok: java-ssrf
        new java.net.URL(v).openStream().close();
    }
}

class SsrfFlowDao {
    

    void exec(String v) throws Exception {
        // ruleid: java-ssrf
        new java.net.URL(v).openStream().close();
    }
}

interface SsrfFlowRepository {
    SsrfFlowRecord findByKey(String key);
}

class SsrfFlowRecord {
    private String label;

    private String note;

    public String getLabel() {
        return label;
    }

    public void setNote(String note) {
        this.note = note;
    }
}

class SsrfFlowForm {
    private String value;

    public String getValue() {
        return value;
    }

    public void setValue(String value) {
        this.value = value;
    }
}

class TaskStatusController {
    private String apiBase;

    @GetMapping("/flow/task")
    public void task(@RequestParam String taskId, @RequestParam String host) throws Exception {
        queryTask(taskId);
        queryHost(host, taskId);
    }

    // the request value lands after a path of a configured API
    private void queryTask(String taskId) throws Exception {
        HttpRequest request = HttpRequest.newBuilder()
            // ok: java-ssrf
            .uri(URI.create(apiBase + "/v2/tasks/" + taskId))
            .build();
    }

    // the host itself comes from the request
    private void queryHost(String host, String taskId) throws Exception {
        HttpRequest request = HttpRequest.newBuilder()
            // ruleid: java-ssrf
            .uri(URI.create(host + "/v2/tasks/" + taskId))
            .build();
    }
}

// --- A request the code sends, not one it receives ---
class SsrfOutgoingRequestModel {
    // This file imports java.net.http.HttpRequest: the object describes a
    // call the code makes, its fields are not what a client sent.
    public void send(HttpRequest request) throws Exception {
        java.net.URL target = new java.net.URL(request.getHeaders().toString());
        // ok: java-ssrf
        target.openConnection();
    }
}

// --- The request value is only a query parameter of a URI the code built ---
class SsrfQueryParameterOnly {
    public Object query(@RequestParam String expr, RestTemplate restTemplate, String datasourceUrl) {
        URI uri = UriComponentsBuilder.fromUriString(datasourceUrl).queryParam("query", expr).build().toUri();
        // ok: java-ssrf
        return restTemplate.exchange(uri, HttpMethod.GET, null, String.class);
    }

    public Object anywhere(@RequestParam String target, RestTemplate restTemplate) {
        URI uri = UriComponentsBuilder.fromUriString(target).queryParam("query", "up").build().toUri();
        // ruleid: java-ssrf
        return restTemplate.exchange(uri, HttpMethod.GET, null, String.class);
    }
}

// --- More ways to an outgoing connection ---

class SsrfMoreClients {
    public InputStream uriOpened(@RequestParam URI target) throws Exception {
        // ruleid: java-ssrf
        return target.toURL().openStream();
    }

    public DataHandler dataSource(@RequestParam String href) throws Exception {
        // ruleid: java-ssrf
        return new DataHandler(new URLDataSource(new URL(href)));
    }

    public String httpClient5(@RequestParam String url, CloseableHttpClient client) throws Exception {
        // ruleid: java-ssrf
        ClassicHttpRequest request = ClassicRequestBuilder.get(url).build();
        return client.execute(request, new BasicHttpClientResponseHandler());
    }

    public String unirest(@RequestParam String url) {
        // ruleid: java-ssrf
        return Unirest.get(url).asString().getBody();
    }

    public String hutool(@RequestParam String url) {
        // ruleid: java-ssrf
        return HttpUtil.get(url);
    }

    public Response asyncClient(@RequestParam String url, AsyncHttpClient client) throws Exception {
        // ruleid: java-ssrf
        return client.prepareGet(url).execute().get();
    }

    public StatusApi feign(@RequestParam String base) {
        // ruleid: java-ssrf
        return Feign.builder().target(StatusApi.class, base);
    }

    public String fixedHost(@RequestParam String id, CloseableHttpClient client) throws Exception {
        // ok: java-ssrf
        ClassicHttpRequest request = ClassicRequestBuilder.get("https://status.example.com/v1").addParameter("id", id).build();
        return client.execute(request, new BasicHttpClientResponseHandler());
    }

    public StatusApi feignConfigured(@Value("${status.url}") String base) {
        // ok: java-ssrf
        return Feign.builder().target(StatusApi.class, base);
    }
}

// --- A host checked by a helper before the request is sent ---

class SsrfCheckedHost {
    private RestTemplate restTemplate;

    public String broadcast(@RequestBody BroadcastRequest request) {
        checkServer(request.getFromHost());
        // ok: java-ssrf
        return restTemplate.getForObject("http://" + request.getFromHost() + "/api/backup", String.class);
    }

    public String broadcastIf(@RequestBody BroadcastRequest request) {
        if (!isAllowedHost(request.getFromHost())) {
            throw new IllegalArgumentException("host");
        }
        // ok: java-ssrf
        return restTemplate.getForObject("http://" + request.getFromHost() + "/api/backup", String.class);
    }

    public String broadcastChecked(@RequestParam String host) {
        checkHost(host);
        // ok: java-ssrf
        return restTemplate.getForObject("http://" + host + "/api/backup", String.class);
    }

    public String broadcastOther(@RequestBody BroadcastRequest request) {
        checkServer(request.getFromHost());
        // ruleid: java-ssrf
        return restTemplate.getForObject("http://" + request.getToHost() + "/api/backup", String.class);
    }

    public String broadcastUnchecked(@RequestBody BroadcastRequest request) {
        // ruleid: java-ssrf
        return restTemplate.getForObject("http://" + request.getFromHost() + "/api/backup", String.class);
    }
}
