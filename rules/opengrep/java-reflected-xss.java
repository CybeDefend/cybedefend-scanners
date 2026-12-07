// Annotated test file for java-reflected-xss. Deliberately vulnerable: do not run.
package com.example.xss;

import java.io.IOException;
import java.io.PrintWriter;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import org.owasp.encoder.Encode;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.util.HtmlUtils;

public class GreetingServlet extends HttpServlet {
    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String name = req.getParameter("name");
        resp.setContentType("text/html");
        // ruleid: java-reflected-xss
        resp.getWriter().println("<h1>Hello " + name + "</h1>");
        PrintWriter out = resp.getWriter();
        // ruleid: java-reflected-xss
        out.write(req.getParameter("msg"));
        // ok: java-reflected-xss
        out.write("<p>" + Encode.forHtml(name) + "</p>");
        // ok: java-reflected-xss
        out.println(HtmlUtils.htmlEscape(req.getParameter("q")));
        // ok: java-reflected-xss
        out.println("<p>static</p>");
    }

    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        resp.setContentType("application/json");
        // ok: java-reflected-xss
        resp.getWriter().write("{\"echo\":\"" + req.getParameter("v") + "\"}");
    }
}

@RestController
class SearchApi {
    @GetMapping("/search")
    public String search(@RequestParam String q) {
        // ruleid: java-reflected-xss
        return "<div>No results for " + q + "</div>";
    }

    @GetMapping("/plain")
    public String plain(@RequestParam String q) {
        // ok: java-reflected-xss
        return "No results for " + q;
    }

    @GetMapping("/escaped")
    public String escaped(@RequestParam String q) {
        // ok: java-reflected-xss
        return "<div>" + HtmlUtils.htmlEscape(q) + "</div>";
    }

    @GetMapping(value = "/json", produces = MediaType.APPLICATION_JSON_VALUE)
    public String json(@RequestParam String q) {
        // ok: java-reflected-xss
        return "{\"q\":\"<" + q + ">\"}";
    }
}

@Controller
class PageController {
    @GetMapping("/page")
    @ResponseBody
    public String page(@RequestParam("title") String title) {
        // ruleid: java-reflected-xss
        return String.format("<html><title>%s</title></html>", title);
    }

    @GetMapping("/view")
    public String view(@RequestParam String title) {
        // ok: java-reflected-xss
        return "<" + title;
    }
}

// Request inputs of JAX-RS / Quarkus / Micronaut / Vert.x / Javalin / Spark handlers.
class FrameworkSources_java_reflected_xss {
    HttpServletResponse resp;
    JdbcTemplate jdbcTemplate;
    DirContext dirCtx;
    MongoCollection<Document> users;
    XPath xpathEngine;
    org.w3c.dom.Document doc;

    @GET
    @Path("/quarkus")
    public void quarkusQuery(@RestQuery String v) throws Exception {
        // ruleid: java-reflected-xss
        resp.getWriter().println("<h1>" + v + "</h1>");
    }

    @Get("/micronaut")
    public void micronautQuery(@QueryValue String v) throws Exception {
        // ruleid: java-reflected-xss
        resp.getWriter().println("<h1>" + v + "</h1>");
    }

    @POST
    @Consumes("text/plain")
    public void jaxrsEntity(String v) throws Exception {
        // ruleid: java-reflected-xss
        resp.getWriter().println("<h1>" + v + "</h1>");
    }

    public void jaxrsUriInfo(@Context UriInfo info) throws Exception {
        String v = info.getQueryParameters().getFirst("q");
        // ruleid: java-reflected-xss
        resp.getWriter().println("<h1>" + v + "</h1>");
    }

    public void micronautRequest(HttpRequest<?> request) throws Exception {
        String v = request.getParameters().get("q");
        // ruleid: java-reflected-xss
        resp.getWriter().println("<h1>" + v + "</h1>");
    }

    public void vertxParam(RoutingContext rc) throws Exception {
        String v = rc.request().getParam("q");
        // ruleid: java-reflected-xss
        resp.getWriter().println("<h1>" + v + "</h1>");
    }

    public void vertxJsonBody(RoutingContext rc) throws Exception {
        String v = rc.body().asJsonObject().getString("q");
        // ruleid: java-reflected-xss
        resp.getWriter().println("<h1>" + v + "</h1>");
    }

    public void vertxLambda(Router router) {
        router.get("/v").handler(ctx -> {
            String v = ctx.request().getParam("q");
            // ruleid: java-reflected-xss
            resp.getWriter().println("<h1>" + v + "</h1>");
        });
    }

    public void javalinLambda(Javalin app) {
        app.get("/j", ctx -> {
            String v = ctx.queryParam("q");
            // ruleid: java-reflected-xss
            resp.getWriter().println("<h1>" + v + "</h1>");
        });
    }

    public void sparkRoute(Request req) throws Exception {
        String v = req.queryParams("q");
        // ruleid: java-reflected-xss
        resp.getWriter().println("<h1>" + v + "</h1>");
    }

    @GET
    @Path("/count")
    public void numericParameter(int v) throws Exception {
        // ok: java-reflected-xss
        resp.getWriter().println("<h1>" + v + "</h1>");
    }

    public void configValue(RoutingContext rc, JsonObject config) throws Exception {
        String v = config.getString("q");
        // ok: java-reflected-xss
        resp.getWriter().println("<h1>" + v + "</h1>");
    }

    public void uriBuilderIsNotARequest() throws Exception {
        String v = UriComponentsBuilder.fromPath("/a").queryParam("x", "y").build().toString();
        // ok: java-reflected-xss
        resp.getWriter().println("<h1>" + v + "</h1>");
    }

    public void vertxNumeric(RoutingContext rc) throws Exception {
        int v = Integer.parseInt(rc.request().getParam("n"));
        // ok: java-reflected-xss
        resp.getWriter().println("<h1>" + v + "</h1>");
    }

    public void unannotatedHelper(String v) throws Exception {
        // ok: java-reflected-xss
        resp.getWriter().println("<h1>" + v + "</h1>");
    }
}

// HTML responses of JAX-RS / Micronaut / Quarkus resources and Javalin handlers.
class FrameworkHtml {
    @GET
    @Produces(MediaType.TEXT_HTML)
    public String hello(@QueryParam("name") String name) {
        // ruleid: java-reflected-xss
        return "<h1>Hello " + name + "</h1>";
    }

    @GET
    @Produces("text/html; charset=utf-8")
    public String greet(@RestQuery String who) {
        // ruleid: java-reflected-xss
        return "<p>Hi " + who + "</p>";
    }

    public void javalin(Javalin app) {
        app.get("/search", ctx -> {
            // ruleid: java-reflected-xss
            ctx.html("<div>No results for " + ctx.queryParam("q") + "</div>");
        });
    }

    @GET
    @Produces(MediaType.APPLICATION_JSON)
    public String json(@QueryParam("name") String name) {
        // ok: java-reflected-xss
        return "<h1>" + name + "</h1>";
    }

    @GET
    @Produces(MediaType.TEXT_HTML)
    public String escaped(@QueryParam("name") String name) {
        // ok: java-reflected-xss
        return "<h1>Hello " + Encode.forHtml(name) + "</h1>";
    }

    public void javalinText(Javalin app) {
        app.get("/plain", ctx -> {
            // ok: java-reflected-xss
            ctx.result("No results for " + ctx.queryParam("q"));
        });
    }
}

// Fully qualified names, printf arguments, request names, encoders called by full name.
class FullyQualifiedServlet_java_reflected_xss {
    public void fqnTypes(javax.servlet.http.HttpServletRequest request,
            javax.servlet.http.HttpServletResponse response) throws java.io.IOException {
        response.setContentType("text/html;charset=UTF-8");
        String v = request.getParameter("v");
        // ruleid: java-reflected-xss
        response.getWriter().println(v);
        // ruleid: java-reflected-xss
        response.getWriter().write(v.toCharArray());
        // ok: java-reflected-xss
        response.getWriter().println(org.owasp.esapi.ESAPI.encoder().encodeForHTML(v));
        // ok: java-reflected-xss
        response.getWriter().println(org.springframework.web.util.HtmlUtils.htmlEscape(v));
        // ok: java-reflected-xss
        response.getWriter().println(org.apache.commons.text.StringEscapeUtils.escapeHtml4(v));
        // ok: java-reflected-xss
        response.getWriter().println(org.owasp.encoder.Encode.forHtmlContent(v));
    }

    public void formatArguments(HttpServletRequest request, HttpServletResponse response)
            throws java.io.IOException {
        String v = request.getParameter("v");
        Object[] values = {"a", v};
        // ruleid: java-reflected-xss
        response.getWriter().printf("Formatted like: %1$s and %2$s.", values);
        // ruleid: java-reflected-xss
        response.getWriter().format(java.util.Locale.US, "<b>%s</b>", v);
        // ruleid: java-reflected-xss
        response.getWriter().printf(v, "x");
        // ok: java-reflected-xss
        response.getWriter().printf("<b>%s</b>", "constant");
        // ok: java-reflected-xss
        response.getWriter().printf("<b>%d</b>", Integer.parseInt(v));
    }

    public void parameterNames(HttpServletRequest request, HttpServletResponse response)
            throws java.io.IOException {
        java.util.Enumeration<String> names = request.getParameterNames();
        while (names.hasMoreElements()) {
            String name = (String) names.nextElement();
            // ruleid: java-reflected-xss
            response.getWriter().println("<li>" + name + "</li>");
        }
    }

    public void headerEnumeration(HttpServletRequest request, HttpServletResponse response)
            throws java.io.IOException {
        String v = "";
        java.util.Enumeration<String> headers = request.getHeaders("Referer");
        if (headers != null && headers.hasMoreElements()) {
            v = headers.nextElement();
        }
        v = java.net.URLDecoder.decode(v, "UTF-8");
        // ruleid: java-reflected-xss
        response.getWriter().print(v);
    }

    public void cookieLoop(HttpServletRequest request, HttpServletResponse response)
            throws java.io.IOException {
        String v = "none";
        javax.servlet.http.Cookie[] cookies = request.getCookies();
        if (cookies != null) {
            for (javax.servlet.http.Cookie c : cookies) {
                if (c.getName().equals("theme")) {
                    v = java.net.URLDecoder.decode(c.getValue(), "UTF-8");
                    break;
                }
            }
        }
        // ruleid: java-reflected-xss
        response.getWriter().write("<body class='" + v + "'>");
    }

    public void parameterMap(HttpServletRequest request, HttpServletResponse response)
            throws java.io.IOException {
        java.util.Map<String, String[]> map = request.getParameterMap();
        String v = "";
        if (!map.isEmpty()) {
            String[] values = map.get("q");
            if (values != null) v = values[0];
        }
        // ruleid: java-reflected-xss
        response.getWriter().println(v);
    }

    public void queryString(HttpServletRequest request, HttpServletResponse response)
            throws java.io.IOException {
        String queryString = request.getQueryString();
        String v = queryString.substring(queryString.indexOf("q=") + 2);
        v = java.net.URLDecoder.decode(v, "UTF-8");
        // ruleid: java-reflected-xss
        response.getWriter().println(v);
    }
}
