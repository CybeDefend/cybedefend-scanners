// Annotated test file for java-xpath-injection. Deliberately vulnerable: do not run.
package com.example.xpath;

import javax.servlet.http.HttpServletRequest;
import javax.xml.xpath.XPath;
import javax.xml.xpath.XPathConstants;
import javax.xml.xpath.XPathExpression;
import javax.xml.xpath.XPathFactory;
import org.springframework.web.bind.annotation.RequestParam;
import org.w3c.dom.Document;

public class XmlUserStore {
    private Document users;

    public Object login(HttpServletRequest req) throws Exception {
        XPath xpath = XPathFactory.newInstance().newXPath();
        String expr = "//user[name='" + req.getParameter("name") + "' and pass='" + req.getParameter("pass") + "']";
        // ruleid: java-xpath-injection
        return xpath.evaluate(expr, users, XPathConstants.NODE);
    }

    public Object compile(@RequestParam String id) throws Exception {
        XPath xpath = XPathFactory.newInstance().newXPath();
        // ruleid: java-xpath-injection
        XPathExpression e = xpath.compile("/orders/order[@id='" + id + "']");
        return e.evaluate(users);
    }

    public Object chained(@RequestParam("q") String q, XPathFactory factory) throws Exception {
        // ruleid: java-xpath-injection
        return factory.newXPath().evaluate("//item[title='" + q + "']", users);
    }

    // --- negatives ---

    public Object constant(@RequestParam String id) throws Exception {
        XPath xpath = XPathFactory.newInstance().newXPath();
        xpath.setXPathVariableResolver(name -> id);
        // ok: java-xpath-injection
        return xpath.evaluate("/orders/order[@id=$id]", users);
    }

    public Object numeric(@RequestParam String idx) throws Exception {
        XPath xpath = XPathFactory.newInstance().newXPath();
        // ok: java-xpath-injection
        return xpath.evaluate("/orders/order[" + Integer.parseInt(idx) + "]", users);
    }

    public Object notXPath(@RequestParam String regex) {
        // ok: java-xpath-injection
        return java.util.regex.Pattern.compile(java.util.regex.Pattern.quote(regex));
    }

    public Object dom4j(@RequestParam String sku, org.dom4j.Document catalog) {
        // ruleid: java-xpath-injection
        return catalog.selectNodes("//product[@sku='" + sku + "']");
    }

    public Object dom4jConstant(org.dom4j.Document catalog) {
        // ok: java-xpath-injection
        return catalog.selectNodes("//product[@active='true']");
    }

}

// Request inputs of JAX-RS / Quarkus / Micronaut / Vert.x / Javalin / Spark handlers.
class FrameworkSources_java_xpath_injection {
    HttpServletResponse resp;
    JdbcTemplate jdbcTemplate;
    DirContext dirCtx;
    MongoCollection<Document> users;
    XPath xpathEngine;
    org.w3c.dom.Document doc;

    @GET
    @Path("/quarkus")
    public void quarkusQuery(@RestQuery String v) throws Exception {
        // ruleid: java-xpath-injection
        xpathEngine.evaluate("//user[name='" + v + "']", doc);
    }

    @Get("/micronaut")
    public void micronautQuery(@QueryValue String v) throws Exception {
        // ruleid: java-xpath-injection
        xpathEngine.evaluate("//user[name='" + v + "']", doc);
    }

    @POST
    @Consumes("text/plain")
    public void jaxrsEntity(String v) throws Exception {
        // ruleid: java-xpath-injection
        xpathEngine.evaluate("//user[name='" + v + "']", doc);
    }

    public void jaxrsUriInfo(@Context UriInfo info) throws Exception {
        String v = info.getQueryParameters().getFirst("q");
        // ruleid: java-xpath-injection
        xpathEngine.evaluate("//user[name='" + v + "']", doc);
    }

    public void micronautRequest(HttpRequest<?> request) throws Exception {
        String v = request.getParameters().get("q");
        // ruleid: java-xpath-injection
        xpathEngine.evaluate("//user[name='" + v + "']", doc);
    }

    public void vertxParam(RoutingContext rc) throws Exception {
        String v = rc.request().getParam("q");
        // ruleid: java-xpath-injection
        xpathEngine.evaluate("//user[name='" + v + "']", doc);
    }

    public void vertxJsonBody(RoutingContext rc) throws Exception {
        String v = rc.body().asJsonObject().getString("q");
        // ruleid: java-xpath-injection
        xpathEngine.evaluate("//user[name='" + v + "']", doc);
    }

    public void vertxLambda(Router router) {
        router.get("/v").handler(ctx -> {
            String v = ctx.request().getParam("q");
            // ruleid: java-xpath-injection
            xpathEngine.evaluate("//user[name='" + v + "']", doc);
        });
    }

    public void javalinLambda(Javalin app) {
        app.get("/j", ctx -> {
            String v = ctx.queryParam("q");
            // ruleid: java-xpath-injection
            xpathEngine.evaluate("//user[name='" + v + "']", doc);
        });
    }

    public void sparkRoute(Request req) throws Exception {
        String v = req.queryParams("q");
        // ruleid: java-xpath-injection
        xpathEngine.evaluate("//user[name='" + v + "']", doc);
    }

    @GET
    @Path("/count")
    public void numericParameter(int v) throws Exception {
        // ok: java-xpath-injection
        xpathEngine.evaluate("//user[name='" + v + "']", doc);
    }

    public void configValue(RoutingContext rc, JsonObject config) throws Exception {
        String v = config.getString("q");
        // ok: java-xpath-injection
        xpathEngine.evaluate("//user[name='" + v + "']", doc);
    }

    public void uriBuilderIsNotARequest() throws Exception {
        String v = UriComponentsBuilder.fromPath("/a").queryParam("x", "y").build().toString();
        // ok: java-xpath-injection
        xpathEngine.evaluate("//user[name='" + v + "']", doc);
    }

    public void vertxNumeric(RoutingContext rc) throws Exception {
        int v = Integer.parseInt(rc.request().getParam("n"));
        // ok: java-xpath-injection
        xpathEngine.evaluate("//user[name='" + v + "']", doc);
    }

    public void unannotatedHelper(String v) throws Exception {
        // ok: java-xpath-injection
        xpathEngine.evaluate("//user[name='" + v + "']", doc);
    }
}

// Fully qualified XPath types and the compile().evaluate() chain.
class FullyQualified_java_xpath_injection {
    public void fqn(javax.servlet.http.HttpServletRequest request, org.w3c.dom.Document xml) throws Exception {
        String id = request.getParameter("id");
        javax.xml.xpath.XPathFactory xpf = javax.xml.xpath.XPathFactory.newInstance();
        javax.xml.xpath.XPath xp = xpf.newXPath();
        String expression = "/Employees/Employee[@emplid='" + id + "']";
        // ruleid: java-xpath-injection
        String a = xp.evaluate(expression, xml);
        // ruleid: java-xpath-injection
        Object b = xp.compile(expression).evaluate(xml, javax.xml.xpath.XPathConstants.NODESET);
    }

    public void fqnVariableResolver(javax.servlet.http.HttpServletRequest request, org.w3c.dom.Document xml)
            throws Exception {
        String id = request.getParameter("id");
        javax.xml.xpath.XPath xp = javax.xml.xpath.XPathFactory.newInstance().newXPath();
        xp.setXPathVariableResolver(name -> id);
        // ok: java-xpath-injection
        String a = xp.evaluate("/Employees/Employee[@emplid=$id]", xml);
    }
}

// --- Flows across methods and classes (inter-procedural analysis) ---

@RestController
class XpathInjectionFlowController {
    private XpathInjectionFlowService service;
    private XPath xpath; private org.w3c.dom.Document doc;

    @GetMapping("/flow/service")
    public void throughServiceAndDao(@RequestParam String value) throws Exception {
        service.run(value);
    }

    @GetMapping("/flow/lookup-name")
    public void throughMethodNamedLikeALookup(@RequestParam String value) throws Exception {
        XpathInjectionFlowRecord record = service.findRecord(value);
        String label = service.getLabelByKey(value);
    }

    @GetMapping("/flow/record-helper")
    public void storedRecordPassedToHelper(@RequestParam String value) throws Exception {
        service.storedRecordPassedToHelper(value);
        service.storedRecordPassedInline(value);
    }

    @PostMapping("/flow/form")
    public void throughFormObject(@RequestBody XpathInjectionFlowForm form) throws Exception {
        service.runForm(form);
    }

    @GetMapping("/flow/bean")
    public void beanFilledFromRequest(@RequestParam String value) throws Exception {
        XpathInjectionFlowForm form = new XpathInjectionFlowForm();
        form.setValue(value);
        // Known limit: the class is in the project and its accessor reads the
        // field without "this.", which the inter-file analysis does not tie to
        // the object. Found without --enable-interfile.
        // todoruleid: java-xpath-injection
        xpath.evaluate("//item[title='" + form.getValue() + "']", doc);
    }

    @GetMapping("/flow/built")
    public void valueBuiltByHelper(@RequestParam String value) throws Exception {
        String built = service.decorate(value);
        // ruleid: java-xpath-injection
        xpath.evaluate("//item[title='" + built + "']", doc);
    }

    @GetMapping("/flow/constant")
    public void constantReturnedByHelper(@RequestParam String value) throws Exception {
        String fixed = service.fixedFor(value);
        // ok: java-xpath-injection
        xpath.evaluate("//item[title='" + fixed + "']", doc);
    }

    @GetMapping("/flow/number")
    public void numberParsedInCallee(@RequestParam String value) throws Exception {
        service.runNumber(value);
    }

    @GetMapping("/flow/record")
    public void storedRecordFromRepository(@RequestParam String value) throws Exception {
        XpathInjectionFlowRecord record = service.findRecord(value);
        record.setNote(value);
        // ok: java-xpath-injection
        xpath.evaluate("//item[title='" + record.getLabel() + "']", doc);
    }
}

class XpathInjectionFlowService {
    private XpathInjectionFlowDao dao;
    private XpathInjectionFlowRepository repository;
    private XPath xpath; private org.w3c.dom.Document doc;

    void run(String v) throws Exception {
        dao.exec(v.trim());
    }

    void storedRecordPassedToHelper(String key) throws Exception {
        XpathInjectionFlowRecord record = repository.selectRecordByKey(key);
        // ok: java-xpath-injection
        xpath.evaluate("//item[title='" + labelOf(record) + "']", doc);
    }

    void storedRecordPassedInline(String key) throws Exception {
        useRecord(repository.findByKey(key));
    }

    private void useRecord(XpathInjectionFlowRecord record) throws Exception {
        // ok: java-xpath-injection
        xpath.evaluate("//item[title='" + record.getLabel() + "']", doc);
    }

    private String labelOf(XpathInjectionFlowRecord record) {
        return record.getLabel();
    }

    XpathInjectionFlowRecord findRecord(String key) throws Exception {
        // ruleid: java-xpath-injection
        xpath.evaluate("//item[title='" + key + "']", doc);
        return repository.findByKey(key);
    }

    String getLabelByKey(String key) throws Exception {
        // ruleid: java-xpath-injection
        xpath.evaluate("//item[title='" + key + "']", doc);
        return repository.findByKey(key).getLabel();
    }

    void runForm(XpathInjectionFlowForm form) throws Exception {
        // ruleid: java-xpath-injection
        xpath.evaluate("//item[title='" + form.getValue() + "']", doc);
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
        // ok: java-xpath-injection
        xpath.evaluate("//item[title='" + String.valueOf(n) + "']", doc);
    }

    void neverCalledWithRequestData(String v) throws Exception {
        // ok: java-xpath-injection
        xpath.evaluate("//item[title='" + v + "']", doc);
    }
}

class XpathInjectionFlowDao {
    private XPath xpath; private org.w3c.dom.Document doc;

    void exec(String v) throws Exception {
        // ruleid: java-xpath-injection
        xpath.evaluate("//item[title='" + v + "']", doc);
    }
}

interface XpathInjectionFlowRepository {
    XpathInjectionFlowRecord findByKey(String key);
}

class XpathInjectionFlowRecord {
    private String label;

    private String note;

    public String getLabel() {
        return label;
    }

    public void setNote(String note) {
        this.note = note;
    }
}

class XpathInjectionFlowForm {
    private String value;

    public String getValue() {
        return value;
    }

    public void setValue(String value) {
        this.value = value;
    }
}
