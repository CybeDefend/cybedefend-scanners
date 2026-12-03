// Annotated test file for java-cors-origin-reflection. Deliberately vulnerable: do not run.
package com.example.cors;

import java.util.Set;
import javax.servlet.FilterChain;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import org.springframework.http.HttpHeaders;
import org.springframework.web.bind.annotation.RequestHeader;

public class CorsFilter {
    private static final Set<String> ALLOWED = Set.of("https://app.example.com");

    public void reflect(HttpServletRequest req, HttpServletResponse resp, FilterChain chain) throws Exception {
        String origin = req.getHeader("Origin");
        // ruleid: java-cors-origin-reflection
        resp.setHeader("Access-Control-Allow-Origin", origin);
        resp.setHeader("Access-Control-Allow-Credentials", "true");
        chain.doFilter(req, resp);
    }

    public void reflectDirect(HttpServletRequest req, HttpServletResponse resp) {
        // ruleid: java-cors-origin-reflection
        resp.addHeader(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, req.getHeader(HttpHeaders.ORIGIN));
    }

    public HttpHeaders spring(@RequestHeader("Origin") String origin) {
        HttpHeaders h = new HttpHeaders();
        // ruleid: java-cors-origin-reflection
        h.setAccessControlAllowOrigin(origin);
        return h;
    }

    // --- negatives ---

    public void allowlist(HttpServletRequest req, HttpServletResponse resp) {
        String origin = req.getHeader("Origin");
        if (ALLOWED.contains(origin)) {
            // ok: java-cors-origin-reflection
            resp.setHeader("Access-Control-Allow-Origin", origin);
        }
    }

    public void exact(HttpServletRequest req, HttpServletResponse resp) {
        String origin = req.getHeader("Origin");
        if (origin.equals("https://admin.example.com"))
            // ok: java-cors-origin-reflection
            resp.setHeader("Access-Control-Allow-Origin", origin);
    }

    public void fixed(HttpServletResponse resp) {
        // ok: java-cors-origin-reflection
        resp.setHeader("Access-Control-Allow-Origin", "https://app.example.com");
    }

    public void configured(HttpServletResponse resp, String configuredOrigin) {
        // ok: java-cors-origin-reflection
        resp.setHeader("Access-Control-Allow-Origin", configuredOrigin);
    }
}

// Request inputs of JAX-RS / Quarkus / Micronaut / Vert.x / Javalin / Spark handlers.
class FrameworkSources_java_cors_origin_reflection {
    HttpServletResponse resp;
    JdbcTemplate jdbcTemplate;
    DirContext dirCtx;
    MongoCollection<Document> users;
    XPath xpathEngine;
    org.w3c.dom.Document doc;

    @GET
    @Path("/quarkus")
    public void quarkusQuery(@RestQuery String v) throws Exception {
        // ruleid: java-cors-origin-reflection
        resp.setHeader("Access-Control-Allow-Origin", v);
    }

    @Get("/micronaut")
    public void micronautQuery(@QueryValue String v) throws Exception {
        // ruleid: java-cors-origin-reflection
        resp.setHeader("Access-Control-Allow-Origin", v);
    }

    @POST
    @Consumes("text/plain")
    public void jaxrsEntity(String v) throws Exception {
        // ruleid: java-cors-origin-reflection
        resp.setHeader("Access-Control-Allow-Origin", v);
    }

    public void jaxrsUriInfo(@Context UriInfo info) throws Exception {
        String v = info.getQueryParameters().getFirst("q");
        // ruleid: java-cors-origin-reflection
        resp.setHeader("Access-Control-Allow-Origin", v);
    }

    public void micronautRequest(HttpRequest<?> request) throws Exception {
        String v = request.getParameters().get("q");
        // ruleid: java-cors-origin-reflection
        resp.setHeader("Access-Control-Allow-Origin", v);
    }

    public void vertxParam(RoutingContext rc) throws Exception {
        String v = rc.request().getParam("q");
        // ruleid: java-cors-origin-reflection
        resp.setHeader("Access-Control-Allow-Origin", v);
    }

    public void vertxJsonBody(RoutingContext rc) throws Exception {
        String v = rc.body().asJsonObject().getString("q");
        // ruleid: java-cors-origin-reflection
        resp.setHeader("Access-Control-Allow-Origin", v);
    }

    public void vertxLambda(Router router) {
        router.get("/v").handler(ctx -> {
            String v = ctx.request().getParam("q");
            // ruleid: java-cors-origin-reflection
            resp.setHeader("Access-Control-Allow-Origin", v);
        });
    }

    public void javalinLambda(Javalin app) {
        app.get("/j", ctx -> {
            String v = ctx.queryParam("q");
            // ruleid: java-cors-origin-reflection
            resp.setHeader("Access-Control-Allow-Origin", v);
        });
    }

    public void sparkRoute(Request req) throws Exception {
        String v = req.queryParams("q");
        // ruleid: java-cors-origin-reflection
        resp.setHeader("Access-Control-Allow-Origin", v);
    }

    @GET
    @Path("/count")
    public void numericParameter(int v) throws Exception {
        // ok: java-cors-origin-reflection
        resp.setHeader("Access-Control-Allow-Origin", v);
    }

    public void configValue(RoutingContext rc, JsonObject config) throws Exception {
        String v = config.getString("q");
        // ok: java-cors-origin-reflection
        resp.setHeader("Access-Control-Allow-Origin", v);
    }

    public void uriBuilderIsNotARequest() throws Exception {
        String v = UriComponentsBuilder.fromPath("/a").queryParam("x", "y").build().toString();
        // ok: java-cors-origin-reflection
        resp.setHeader("Access-Control-Allow-Origin", v);
    }

    public void vertxNumeric(RoutingContext rc) throws Exception {
        int v = Integer.parseInt(rc.request().getParam("n"));
        // ok: java-cors-origin-reflection
        resp.setHeader("Access-Control-Allow-Origin", v);
    }

    public void unannotatedHelper(String v) throws Exception {
        // ok: java-cors-origin-reflection
        resp.setHeader("Access-Control-Allow-Origin", v);
    }
}

// Adversarial cases (fully qualified names, look-alikes, safe twins).
class Round5_java_cors_origin_reflection {
    static final java.util.Set<String> ORIGINS = java.util.Set.of("https://app.example.com");

    void cors(javax.servlet.http.HttpServletRequest req, javax.servlet.http.HttpServletResponse resp) {
        String origin = req.getHeader("Origin");
        // ruleid: java-cors-origin-reflection
        resp.addHeader("Access-Control-Allow-Origin", req.getHeader("Origin"));
        if (ORIGINS.contains(origin)) {
            // ok: java-cors-origin-reflection
            resp.setHeader("Access-Control-Allow-Origin", origin);
        }
        // ok: java-cors-origin-reflection
        resp.setHeader("Access-Control-Allow-Origin", "https://app.example.com");
    }
}
