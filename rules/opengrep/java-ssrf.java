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
class Round5_java_ssrf {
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
