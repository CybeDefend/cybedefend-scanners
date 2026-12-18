// Annotated test file for java-open-redirect. Deliberately vulnerable: do not run.
package com.example.redirect;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import javax.servlet.http.HttpServletRequest;
import javax.ws.rs.core.Response;
import javax.ws.rs.core.UriBuilder;
import javax.servlet.http.HttpServletResponse;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.ModelAndView;
import org.springframework.web.servlet.view.RedirectView;

@Controller
public class LoginController {

    public void servlet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String next = req.getParameter("next");
        // ruleid: java-open-redirect
        resp.sendRedirect(next);
    }

    @GetMapping("/login/done")
    public String springView(@RequestParam("returnTo") String returnTo) {
        // ruleid: java-open-redirect
        return "redirect:" + returnTo;
    }

    @GetMapping("/go")
    public ModelAndView mav(@RequestParam String url) {
        // ruleid: java-open-redirect
        return new ModelAndView("redirect:" + url);
    }

    @GetMapping("/rv")
    public RedirectView rv(@RequestParam String target) {
        // ruleid: java-open-redirect
        return new RedirectView(target);
    }

    @GetMapping("/re")
    public ResponseEntity<Void> entity(@RequestParam String to) {
        // ruleid: java-open-redirect
        return ResponseEntity.status(HttpStatus.FOUND).location(URI.create(to)).build();
    }

    public void header(HttpServletRequest req, HttpServletResponse resp) {
        // ruleid: java-open-redirect
        resp.setHeader("Location", req.getParameter("u"));
    }

    public void slashPrefix(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        // ruleid: java-open-redirect
        resp.sendRedirect("/" + req.getParameter("path"));
    }

    // --- negatives ---

    @GetMapping("/owners/new")
    public String relative(@RequestParam String ownerId) {
        // ok: java-open-redirect
        return "redirect:/owners/" + ownerId;
    }

    public void fixedPath(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        // ok: java-open-redirect
        resp.sendRedirect("/account?tab=" + req.getParameter("tab"));
    }

    public void encoded(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String next = URLEncoder.encode(req.getParameter("next"), StandardCharsets.UTF_8);
        // ok: java-open-redirect
        resp.sendRedirect(req.getContextPath() + "/login?next=" + next);
    }

    public void constant(HttpServletResponse resp) throws IOException {
        // ok: java-open-redirect
        resp.sendRedirect("/home");
    }

    public void fromConfig(HttpServletResponse resp, String logoutUrl) throws IOException {
        // ok: java-open-redirect
        resp.sendRedirect(logoutUrl);
    }
    public void tenantHome(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        TenantRecord tenant = tenants.getTenantById(req.getParameter("tenant"));
        // ok: java-open-redirect
        resp.sendRedirect(tenant.getInitialPath());
    }


    @GetMapping("/resources/{path}")
    public Response themeResource(@PathVariable String path) {
        URI target = UriBuilder.fromPath("/resources/v2").path(path).build();
        // ok: java-open-redirect
        return Response.temporaryRedirect(target).build();
    }

    @GetMapping("/jaxrs-go")
    public Response jaxrs(@RequestParam String to) {
        // ruleid: java-open-redirect
        return Response.seeOther(URI.create(to)).build();
    }

}

// Request inputs of JAX-RS / Quarkus / Micronaut / Vert.x / Javalin / Spark handlers.
class FrameworkSources_java_open_redirect {
    HttpServletResponse resp;
    JdbcTemplate jdbcTemplate;
    DirContext dirCtx;
    MongoCollection<Document> users;
    XPath xpathEngine;
    org.w3c.dom.Document doc;

    @GET
    @Path("/quarkus")
    public void quarkusQuery(@RestQuery String v) throws Exception {
        // ruleid: java-open-redirect
        resp.sendRedirect(v);
    }

    @Get("/micronaut")
    public void micronautQuery(@QueryValue String v) throws Exception {
        // ruleid: java-open-redirect
        resp.sendRedirect(v);
    }

    @POST
    @Consumes("text/plain")
    public void jaxrsEntity(String v) throws Exception {
        // ruleid: java-open-redirect
        resp.sendRedirect(v);
    }

    public void jaxrsUriInfo(@Context UriInfo info) throws Exception {
        String v = info.getQueryParameters().getFirst("q");
        // ruleid: java-open-redirect
        resp.sendRedirect(v);
    }

    public void micronautRequest(HttpRequest<?> request) throws Exception {
        String v = request.getParameters().get("q");
        // ruleid: java-open-redirect
        resp.sendRedirect(v);
    }

    public void vertxParam(RoutingContext rc) throws Exception {
        String v = rc.request().getParam("q");
        // ruleid: java-open-redirect
        resp.sendRedirect(v);
    }

    public void vertxJsonBody(RoutingContext rc) throws Exception {
        String v = rc.body().asJsonObject().getString("q");
        // ruleid: java-open-redirect
        resp.sendRedirect(v);
    }

    public void vertxLambda(Router router) {
        router.get("/v").handler(ctx -> {
            String v = ctx.request().getParam("q");
            // ruleid: java-open-redirect
            resp.sendRedirect(v);
        });
    }

    public void javalinLambda(Javalin app) {
        app.get("/j", ctx -> {
            String v = ctx.queryParam("q");
            // ruleid: java-open-redirect
            resp.sendRedirect(v);
        });
    }

    public void sparkRoute(Request req) throws Exception {
        String v = req.queryParams("q");
        // ruleid: java-open-redirect
        resp.sendRedirect(v);
    }

    @GET
    @Path("/count")
    public void numericParameter(int v) throws Exception {
        // ok: java-open-redirect
        resp.sendRedirect(v);
    }

    public void configValue(RoutingContext rc, JsonObject config) throws Exception {
        String v = config.getString("q");
        // ok: java-open-redirect
        resp.sendRedirect(v);
    }

    public void uriBuilderIsNotARequest() throws Exception {
        String v = UriComponentsBuilder.fromPath("/a").queryParam("x", "y").build().toString();
        // ok: java-open-redirect
        resp.sendRedirect(v);
    }

    public void vertxNumeric(RoutingContext rc) throws Exception {
        int v = Integer.parseInt(rc.request().getParam("n"));
        // ok: java-open-redirect
        resp.sendRedirect(v);
    }

    public void unannotatedHelper(String v) throws Exception {
        // ok: java-open-redirect
        resp.sendRedirect(v);
    }
}

// Redirect helpers of JAX-RS, Micronaut, Javalin and Vert.x.
class FrameworkRedirects {
    @GET
    public Response jaxrs(@QueryParam("next") String next) {
        // ruleid: java-open-redirect
        return Response.status(302).location(URI.create(next)).build();
    }

    @Get("/login")
    public HttpResponse<?> micronaut(@QueryValue String next) {
        // ruleid: java-open-redirect
        return HttpResponse.redirect(URI.create(next));
    }

    public void javalin(Javalin app) {
        app.get("/go", ctx -> {
            // ruleid: java-open-redirect
            ctx.redirect(ctx.queryParam("to"));
        });
    }

    public void vertx(RoutingContext rc) {
        String target = rc.request().getParam("to");
        // ruleid: java-open-redirect
        rc.response().putHeader("Location", target).setStatusCode(302).end();
    }

    public HttpResponse<?> micronautConstant() {
        // ok: java-open-redirect
        return HttpResponse.redirect(URI.create("/home"));
    }

    public void javalinRelative(Javalin app) {
        app.get("/go", ctx -> {
            // ok: java-open-redirect
            ctx.redirect("/dashboard/" + ctx.pathParam("id"));
        });
    }

    @GET
    public Response verified(@QueryParam("redirect_uri") String redirectUri, ClientModel client) {
        String checked = RedirectUtils.verifyRedirectUri(session, redirectUri, client);
        UriBuilder builder = UriBuilder.fromUri(checked).queryParam("error", "denied");
        // ok: java-open-redirect
        return Response.status(302).location(builder.build()).build();
    }

    @GET
    public Response verifiedSession(@QueryParam("session") String sessionId) {
        AuthSession auth = new SessionChecks(sessionId).initialVerifyAuthSession();
        URI next = flowUrl(auth.getTabId());
        // ok: java-open-redirect
        return Response.status(Response.Status.FOUND).location(next).build();
    }

    @GET
    public Response queryValueOnly(@QueryParam("nonce") String nonce) {
        UriBuilder builder = UriBuilder.fromUri("https://app.example.com/linked").queryParam("nonce", nonce);
        // ok: java-open-redirect
        return Response.status(302).location(builder.build()).build();
    }

    @GET
    public Response baseFromRequest(@QueryParam("redirect_uri") String redirectUri, @QueryParam("state") String state) {
        UriBuilder builder = UriBuilder.fromUri(redirectUri).queryParam("state", state);
        // ruleid: java-open-redirect
        return Response.status(302).location(builder.build()).build();
    }
}

// Fully qualified servlet types, Location header variants, host allowlists.
class Extra_java_open_redirect {
    static final java.util.Set<String> ALLOWED_HOSTS = java.util.Set.of("app.example.com");

    public void fqn(javax.servlet.http.HttpServletRequest request, javax.servlet.http.HttpServletResponse response)
            throws Exception {
        String next = request.getParameter("next");
        // ruleid: java-open-redirect
        response.sendRedirect(next);
        // ruleid: java-open-redirect
        response.sendRedirect(response.encodeRedirectURL(next));
        response.setStatus(302);
        // ruleid: java-open-redirect
        response.setHeader("Location", next);
    }

    public Object springVariants(@RequestParam String next) {
        org.springframework.http.HttpHeaders headers = new org.springframework.http.HttpHeaders();
        // ruleid: java-open-redirect
        headers.setLocation(java.net.URI.create(next));
        // ruleid: java-open-redirect
        return new org.springframework.web.servlet.view.RedirectView(next);
    }

    public void relativeOnly(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String next = request.getParameter("next");
        // A context path may be empty: "/" followed by "/evil.example" is a protocol-relative URL.
        // ruleid: java-open-redirect
        response.sendRedirect(request.getContextPath() + "/" + next);
        // ok: java-open-redirect
        response.sendRedirect(request.getContextPath() + "/account/" + next);
        // ok: java-open-redirect
        response.sendRedirect("/login?return=" + java.net.URLEncoder.encode(next, "UTF-8"));
    }

    public void hostAllowlist(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String next = request.getParameter("next");
        java.net.URI uri = java.net.URI.create(next);
        if (uri.getHost() == null || !ALLOWED_HOSTS.contains(uri.getHost())) {
            response.sendError(400);
            return;
        }
        // ok: java-open-redirect
        response.sendRedirect(next);
    }

    public void localPathCheck(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String next = request.getParameter("next");
        if (next != null && next.startsWith("/") && !next.startsWith("//")) {
            // ok: java-open-redirect
            response.sendRedirect(next);
        }
    }

    static final java.util.Map<String, String> TARGETS = java.util.Map.of("docs", "https://docs.example.com/");

    public void mappedTarget(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String url = TARGETS.get(request.getParameter("key"));
        // ok: java-open-redirect
        response.sendRedirect(url);
    }

    public void mappedTargetInjectedMap(HttpServletRequest request, HttpServletResponse response,
            java.util.Map<String, String> targets) throws Exception {
        String url = targets.get(request.getParameter("key"));
        // The rule cannot tell that this map holds no request data: only constant maps are trusted.
        // todook: java-open-redirect
        response.sendRedirect(url);
    }

    public void portalRedirectFilter(HttpServletRequest request, HttpServletResponse response, Portal portal)
            throws Exception {
        String redirect = request.getParameter("redirect");
        // ok: java-open-redirect
        response.sendRedirect(portal.escapeRedirect(redirect));
        // ok: java-open-redirect
        response.sendRedirect(RedirectUtils.toSafeRedirectUrl(redirect));
    }

    public void backToReferer(HttpServletRequest request, HttpServletResponse response) throws Exception {
        // ok: java-open-redirect
        response.sendRedirect(request.getHeader("Referer"));
    }

    public void otherHeader(HttpServletRequest request, HttpServletResponse response) throws Exception {
        // ruleid: java-open-redirect
        response.sendRedirect(request.getHeader("X-Return-To"));
    }

    public void slashCheckOnly(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String from = request.getParameter("from");
        if (from != null && from.startsWith("/") && !from.equals("/loginError")) {
            // "//evil.example" passes this test.
            // ruleid: java-open-redirect
            response.sendRedirect(from);
        }
    }

    public void staplerRedirect(@QueryParameter String from, StaplerResponse rsp) throws Exception {
        // ruleid: java-open-redirect
        rsp.sendRedirect2(from);
    }

    public void liferayParamUtil(HttpServletRequest request, HttpServletResponse response, Portal portal)
            throws Exception {
        String redirect = ParamUtil.getString(request, "redirect");
        // ruleid: java-open-redirect
        response.sendRedirect(redirect);
        // ok: java-open-redirect
        response.sendRedirect(portal.escapeRedirect(redirect));
    }

    public void validatedInCondition(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String from = request.getParameter("from");
        if (from != null && RedirectRules.isSafeToRedirectTo(from)) {
            // ok: java-open-redirect
            response.sendRedirect(from);
        }
    }

    public void blankCheckIsNotValidation(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String from = request.getParameter("from");
        if (StringUtils.isNotBlank(from)) {
            // ruleid: java-open-redirect
            response.sendRedirect(from);
        }
    }

    public void queryStringReappended(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String path = request.getContextPath() + "/secured";
        String q = request.getQueryString();
        if (q != null) {
            path += '?' + q;
        }
        // ok: java-open-redirect
        response.sendRedirect(path);
        // ok: java-open-redirect
        response.sendRedirect("/search?q=" + request.getParameter("q") + "&page=" + request.getParameter("page"));
    }
}

// --- Flows across methods and classes (inter-procedural analysis) ---

@RestController
class OpenRedirectFlowController {
    private OpenRedirectFlowService service;
    private HttpServletResponse resp;

    @GetMapping("/flow/service")
    public void throughServiceAndDao(@RequestParam String value) throws Exception {
        service.run(value);
    }

    @GetMapping("/flow/lookup-name")
    public void throughMethodNamedLikeALookup(@RequestParam String value) throws Exception {
        OpenRedirectFlowRecord record = service.findRecord(value);
        String label = service.getLabelByKey(value);
    }

    @GetMapping("/flow/record-helper")
    public void storedRecordPassedToHelper(@RequestParam String value) throws Exception {
        service.storedRecordPassedToHelper(value);
        service.storedRecordPassedInline(value);
    }

    @PostMapping("/flow/form")
    public void throughFormObject(@RequestBody OpenRedirectFlowForm form) throws Exception {
        service.runForm(form);
    }

    @GetMapping("/flow/bean")
    public void beanFilledFromRequest(@RequestParam String value) throws Exception {
        OpenRedirectFlowForm form = new OpenRedirectFlowForm();
        form.setValue(value);
        // Known limit: the class is in the project and its accessor reads the
        // field without "this.", which the inter-file analysis does not tie to
        // the object. Found without --enable-interfile.
        // todoruleid: java-open-redirect
        resp.sendRedirect(form.getValue());
    }

    @GetMapping("/flow/built")
    public void valueBuiltByHelper(@RequestParam String value) throws Exception {
        String built = service.decorate(value);
        // ruleid: java-open-redirect
        resp.sendRedirect(built);
    }

    @GetMapping("/flow/constant")
    public void constantReturnedByHelper(@RequestParam String value) throws Exception {
        String fixed = service.fixedFor(value);
        // ok: java-open-redirect
        resp.sendRedirect(fixed);
    }

    @GetMapping("/flow/number")
    public void numberParsedInCallee(@RequestParam String value) throws Exception {
        service.runNumber(value);
    }

    @GetMapping("/flow/record")
    public void storedRecordFromRepository(@RequestParam String value) throws Exception {
        OpenRedirectFlowRecord record = service.findRecord(value);
        record.setNote(value);
        // ok: java-open-redirect
        resp.sendRedirect(record.getLabel());
    }
}

class OpenRedirectFlowService {
    private OpenRedirectFlowDao dao;
    private OpenRedirectFlowRepository repository;
    private HttpServletResponse resp;

    void run(String v) throws Exception {
        dao.exec(v.trim());
    }

    void storedRecordPassedToHelper(String key) throws Exception {
        OpenRedirectFlowRecord record = repository.selectRecordByKey(key);
        // ok: java-open-redirect
        resp.sendRedirect(labelOf(record));
    }

    void storedRecordPassedInline(String key) throws Exception {
        useRecord(repository.findByKey(key));
    }

    private void useRecord(OpenRedirectFlowRecord record) throws Exception {
        // ok: java-open-redirect
        resp.sendRedirect(record.getLabel());
    }

    private String labelOf(OpenRedirectFlowRecord record) {
        return record.getLabel();
    }

    OpenRedirectFlowRecord findRecord(String key) throws Exception {
        // ruleid: java-open-redirect
        resp.sendRedirect(key);
        return repository.findByKey(key);
    }

    String getLabelByKey(String key) throws Exception {
        // ruleid: java-open-redirect
        resp.sendRedirect(key);
        return repository.findByKey(key).getLabel();
    }

    void runForm(OpenRedirectFlowForm form) throws Exception {
        // ruleid: java-open-redirect
        resp.sendRedirect(form.getValue());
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
        // ok: java-open-redirect
        resp.sendRedirect(String.valueOf(n));
    }

    void neverCalledWithRequestData(String v) throws Exception {
        // ok: java-open-redirect
        resp.sendRedirect(v);
    }
}

class OpenRedirectFlowDao {
    private HttpServletResponse resp;

    void exec(String v) throws Exception {
        // ruleid: java-open-redirect
        resp.sendRedirect(v);
    }
}

interface OpenRedirectFlowRepository {
    OpenRedirectFlowRecord findByKey(String key);
}

class OpenRedirectFlowRecord {
    private String label;

    private String note;

    public String getLabel() {
        return label;
    }

    public void setNote(String note) {
        this.note = note;
    }
}

class OpenRedirectFlowForm {
    private String value;

    public String getValue() {
        return value;
    }

    public void setValue(String value) {
        this.value = value;
    }
}

// --- A query string split into a map of lists by a helper of the project ---
class OpenRedirectQueryMap {
    static java.util.Map<String, java.util.List<String>> splitQuery(String query) throws Exception {
        java.util.Map<String, java.util.List<String>> pairs = new java.util.LinkedHashMap<>();
        for (String pair : query.split("&")) {
            int idx = pair.indexOf("=");
            String key = java.net.URLDecoder.decode(pair.substring(0, idx), "UTF-8");
            if (!pairs.containsKey(key)) {
                pairs.put(key, new java.util.LinkedList<String>());
            }
            String value = java.net.URLDecoder.decode(pair.substring(idx + 1), "UTF-8");
            pairs.get(key).add(value);
        }
        return pairs;
    }

    public void login(HttpServletRequest request, HttpServletResponse response) throws Exception {
        java.util.Map<String, java.util.List<String>> qs = splitQuery(request.getQueryString());
        // ruleid: java-open-redirect
        response.sendRedirect(qs.get("redirectUrl").get(0));
    }
}

// --- Stapler and WebFlux functional responses ---

class OpenRedirectStaplerAndWebFlux {
    public HttpResponse doFinish(StaplerRequest request) {
        String target = request.getParameter("from");
        // ruleid: java-open-redirect
        return new HttpRedirect(target);
    }

    public HttpResponse doHome(StaplerRequest request) {
        String target = request.getParameter("from");
        // ok: java-open-redirect
        return new HttpRedirect(request.getContextPath() + "/");
    }

    public Mono<ServerResponse> next(ServerRequest request) {
        String target = request.queryParam("next").orElse("/");
        // ruleid: java-open-redirect
        return ServerResponse.temporaryRedirect(URI.create(target)).build();
    }
}
