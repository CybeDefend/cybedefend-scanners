// Annotated test file for java-ldap-injection. Deliberately vulnerable: do not run.
package com.example.ldap;

import javax.naming.NamingEnumeration;
import javax.naming.directory.DirContext;
import javax.naming.directory.InitialDirContext;
import javax.naming.directory.SearchControls;
import javax.servlet.http.HttpServletRequest;
import org.springframework.ldap.core.LdapTemplate;
import org.springframework.ldap.filter.EqualsFilter;
import org.springframework.ldap.query.LdapQueryBuilder;
import org.springframework.ldap.support.LdapEncoder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;

public class DirectoryController {
    private DirContext ctx;
    private LdapTemplate ldapTemplate;

    public NamingEnumeration<?> login(HttpServletRequest req) throws Exception {
        String user = req.getParameter("user");
        String filter = "(&(uid=" + user + ")(objectClass=person))";
        // ruleid: java-ldap-injection
        return ctx.search("ou=people,dc=example,dc=com", filter, new SearchControls());
    }

    @GetMapping("/find")
    public Object find(@RequestParam String mail) {
        // ruleid: java-ldap-injection
        return ldapTemplate.search("ou=people", "(mail=" + mail + ")", (Object ctx) -> ctx);
    }

    @GetMapping("/auth")
    public boolean auth(@RequestParam String uid, @RequestParam String pw) {
        // ruleid: java-ldap-injection
        return ldapTemplate.authenticate("", "(uid=" + uid + ")", pw);
    }

    public Object initial(@RequestParam String cn, InitialDirContext dir) throws Exception {
        // ruleid: java-ldap-injection
        return dir.search("dc=example", String.format("(cn=%s)", cn), null);
    }

    // --- negatives ---

    public Object parameterised(HttpServletRequest req) throws Exception {
        String user = req.getParameter("user");
        // ok: java-ldap-injection
        return ctx.search("ou=people", "(uid={0})", new Object[] {user}, new SearchControls());
    }

    public Object encoded(@RequestParam String mail) {
        // ok: java-ldap-injection
        return ldapTemplate.search("ou=people", "(mail=" + LdapEncoder.filterEncode(mail) + ")", (Object ctx) -> ctx);
    }

    public Object filterObject(@RequestParam String uid, @RequestParam String pw) {
        // ok: java-ldap-injection
        return ldapTemplate.authenticate("", new EqualsFilter("uid", uid).encode(), pw);
    }

    public Object builder(@RequestParam String uid) {
        // ok: java-ldap-injection
        return ldapTemplate.search(LdapQueryBuilder.query().where("uid").is(uid), (Object ctx) -> ctx);
    }

    public Object fromConfig(String groupFilter) throws Exception {
        // ok: java-ldap-injection
        return ctx.search("ou=groups", groupFilter, new SearchControls());
    }
}

// Request inputs of JAX-RS / Quarkus / Micronaut / Vert.x / Javalin / Spark handlers.
class FrameworkSources_java_ldap_injection {
    HttpServletResponse resp;
    JdbcTemplate jdbcTemplate;
    DirContext dirCtx;
    MongoCollection<Document> users;
    XPath xpathEngine;
    org.w3c.dom.Document doc;

    @GET
    @Path("/quarkus")
    public void quarkusQuery(@RestQuery String v) throws Exception {
        // ruleid: java-ldap-injection
        dirCtx.search("ou=people,dc=example,dc=com", "(uid=" + v + ")", new SearchControls());
    }

    @Get("/micronaut")
    public void micronautQuery(@QueryValue String v) throws Exception {
        // ruleid: java-ldap-injection
        dirCtx.search("ou=people,dc=example,dc=com", "(uid=" + v + ")", new SearchControls());
    }

    @POST
    @Consumes("text/plain")
    public void jaxrsEntity(String v) throws Exception {
        // ruleid: java-ldap-injection
        dirCtx.search("ou=people,dc=example,dc=com", "(uid=" + v + ")", new SearchControls());
    }

    public void jaxrsUriInfo(@Context UriInfo info) throws Exception {
        String v = info.getQueryParameters().getFirst("q");
        // ruleid: java-ldap-injection
        dirCtx.search("ou=people,dc=example,dc=com", "(uid=" + v + ")", new SearchControls());
    }

    public void micronautRequest(HttpRequest<?> request) throws Exception {
        String v = request.getParameters().get("q");
        // ruleid: java-ldap-injection
        dirCtx.search("ou=people,dc=example,dc=com", "(uid=" + v + ")", new SearchControls());
    }

    public void vertxParam(RoutingContext rc) throws Exception {
        String v = rc.request().getParam("q");
        // ruleid: java-ldap-injection
        dirCtx.search("ou=people,dc=example,dc=com", "(uid=" + v + ")", new SearchControls());
    }

    public void vertxJsonBody(RoutingContext rc) throws Exception {
        String v = rc.body().asJsonObject().getString("q");
        // ruleid: java-ldap-injection
        dirCtx.search("ou=people,dc=example,dc=com", "(uid=" + v + ")", new SearchControls());
    }

    public void vertxLambda(Router router) {
        router.get("/v").handler(ctx -> {
            String v = ctx.request().getParam("q");
            // ruleid: java-ldap-injection
            dirCtx.search("ou=people,dc=example,dc=com", "(uid=" + v + ")", new SearchControls());
        });
    }

    public void javalinLambda(Javalin app) {
        app.get("/j", ctx -> {
            String v = ctx.queryParam("q");
            // ruleid: java-ldap-injection
            dirCtx.search("ou=people,dc=example,dc=com", "(uid=" + v + ")", new SearchControls());
        });
    }

    public void sparkRoute(Request req) throws Exception {
        String v = req.queryParams("q");
        // ruleid: java-ldap-injection
        dirCtx.search("ou=people,dc=example,dc=com", "(uid=" + v + ")", new SearchControls());
    }

    @GET
    @Path("/count")
    public void numericParameter(int v) throws Exception {
        // ok: java-ldap-injection
        dirCtx.search("ou=people,dc=example,dc=com", "(uid=" + v + ")", new SearchControls());
    }

    public void configValue(RoutingContext rc, JsonObject config) throws Exception {
        String v = config.getString("q");
        // ok: java-ldap-injection
        dirCtx.search("ou=people,dc=example,dc=com", "(uid=" + v + ")", new SearchControls());
    }

    public void uriBuilderIsNotARequest() throws Exception {
        String v = UriComponentsBuilder.fromPath("/a").queryParam("x", "y").build().toString();
        // ok: java-ldap-injection
        dirCtx.search("ou=people,dc=example,dc=com", "(uid=" + v + ")", new SearchControls());
    }

    public void vertxNumeric(RoutingContext rc) throws Exception {
        int v = Integer.parseInt(rc.request().getParam("n"));
        // ok: java-ldap-injection
        dirCtx.search("ou=people,dc=example,dc=com", "(uid=" + v + ")", new SearchControls());
    }

    public void unannotatedHelper(String v) throws Exception {
        // ok: java-ldap-injection
        dirCtx.search("ou=people,dc=example,dc=com", "(uid=" + v + ")", new SearchControls());
    }
}

// Fully qualified JNDI types, filter with arguments, encoders called by full name.
class FullyQualified_java_ldap_injection {
    public void fqn(javax.servlet.http.HttpServletRequest request, javax.naming.directory.DirContext ctx)
            throws Exception {
        String uid = request.getParameter("uid");
        javax.naming.directory.SearchControls sc = new javax.naming.directory.SearchControls();
        String filter = "(&(objectclass=person)(uid=" + uid + "))";
        // ruleid: java-ldap-injection
        ctx.search("ou=users,ou=system", filter, sc);
        Object[] args = new Object[] {"x"};
        String withArgs = "(&(objectclass=person))(|(uid=" + uid + ")(street={0}))";
        // ruleid: java-ldap-injection
        ctx.search("ou=users,ou=system", withArgs, args, sc);
    }

    public void fqnSafe(javax.servlet.http.HttpServletRequest request, javax.naming.directory.DirContext ctx)
            throws Exception {
        String uid = request.getParameter("uid");
        javax.naming.directory.SearchControls sc = new javax.naming.directory.SearchControls();
        // ok: java-ldap-injection
        ctx.search("ou=users,ou=system", "(uid={0})", new Object[] {uid}, sc);
        String encoded = org.owasp.esapi.ESAPI.encoder().encodeForLDAP(uid);
        // ok: java-ldap-injection
        ctx.search("ou=users,ou=system", "(uid=" + encoded + ")", sc);
        String springEncoded = org.springframework.ldap.support.LdapEncoder.filterEncode(uid);
        // ok: java-ldap-injection
        ctx.search("ou=users,ou=system", "(uid=" + springEncoded + ")", sc);
    }

    public void unrelatedSearch(javax.servlet.http.HttpServletRequest request, SearchIndex index) {
        // ok: java-ldap-injection
        index.search("people", "(uid=" + request.getParameter("uid") + ")");
    }
}

// --- Flows across methods and classes (inter-procedural analysis) ---

@RestController
class LdapInjectionFlowController {
    private LdapInjectionFlowService service;
    private LdapTemplate ldapTemplate;

    @GetMapping("/flow/service")
    public void throughServiceAndDao(@RequestParam String value) throws Exception {
        service.run(value);
    }

    @GetMapping("/flow/lookup-name")
    public void throughMethodNamedLikeALookup(@RequestParam String value) throws Exception {
        LdapInjectionFlowRecord record = service.findRecord(value);
        String label = service.getLabelByKey(value);
    }

    @GetMapping("/flow/record-helper")
    public void storedRecordPassedToHelper(@RequestParam String value) throws Exception {
        service.storedRecordPassedToHelper(value);
        service.storedRecordPassedInline(value);
    }

    @PostMapping("/flow/form")
    public void throughFormObject(@RequestBody LdapInjectionFlowForm form) throws Exception {
        service.runForm(form);
    }

    @GetMapping("/flow/bean")
    public void beanFilledFromRequest(@RequestParam String value) throws Exception {
        LdapInjectionFlowForm form = new LdapInjectionFlowForm();
        form.setValue(value);
        // Known limit: the class is in the project and its accessor reads the
        // field without "this.", which the inter-file analysis does not tie to
        // the object. Found without --enable-interfile.
        // todoruleid: java-ldap-injection
        ldapTemplate.search("ou=people", "(uid=" + form.getValue() + ")", (Object c) -> c);
    }

    @GetMapping("/flow/built")
    public void valueBuiltByHelper(@RequestParam String value) throws Exception {
        String built = service.decorate(value);
        // ruleid: java-ldap-injection
        ldapTemplate.search("ou=people", "(uid=" + built + ")", (Object c) -> c);
    }

    @GetMapping("/flow/constant")
    public void constantReturnedByHelper(@RequestParam String value) throws Exception {
        String fixed = service.fixedFor(value);
        // ok: java-ldap-injection
        ldapTemplate.search("ou=people", "(uid=" + fixed + ")", (Object c) -> c);
    }

    @GetMapping("/flow/number")
    public void numberParsedInCallee(@RequestParam String value) throws Exception {
        service.runNumber(value);
    }

    @GetMapping("/flow/record")
    public void storedRecordFromRepository(@RequestParam String value) throws Exception {
        LdapInjectionFlowRecord record = service.findRecord(value);
        record.setNote(value);
        // ok: java-ldap-injection
        ldapTemplate.search("ou=people", "(uid=" + record.getLabel() + ")", (Object c) -> c);
    }
}

class LdapInjectionFlowService {
    private LdapInjectionFlowDao dao;
    private LdapInjectionFlowRepository repository;
    private LdapTemplate ldapTemplate;

    void run(String v) throws Exception {
        dao.exec(v.trim());
    }

    void storedRecordPassedToHelper(String key) throws Exception {
        LdapInjectionFlowRecord record = repository.selectRecordByKey(key);
        // ok: java-ldap-injection
        ldapTemplate.search("ou=people", "(uid=" + labelOf(record) + ")", (Object c) -> c);
    }

    void storedRecordPassedInline(String key) throws Exception {
        useRecord(repository.findByKey(key));
    }

    private void useRecord(LdapInjectionFlowRecord record) throws Exception {
        // ok: java-ldap-injection
        ldapTemplate.search("ou=people", "(uid=" + record.getLabel() + ")", (Object c) -> c);
    }

    private String labelOf(LdapInjectionFlowRecord record) {
        return record.getLabel();
    }

    LdapInjectionFlowRecord findRecord(String key) throws Exception {
        // ruleid: java-ldap-injection
        ldapTemplate.search("ou=people", "(uid=" + key + ")", (Object c) -> c);
        return repository.findByKey(key);
    }

    String getLabelByKey(String key) throws Exception {
        // ruleid: java-ldap-injection
        ldapTemplate.search("ou=people", "(uid=" + key + ")", (Object c) -> c);
        return repository.findByKey(key).getLabel();
    }

    void runForm(LdapInjectionFlowForm form) throws Exception {
        // ruleid: java-ldap-injection
        ldapTemplate.search("ou=people", "(uid=" + form.getValue() + ")", (Object c) -> c);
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
        // ok: java-ldap-injection
        ldapTemplate.search("ou=people", "(uid=" + String.valueOf(n) + ")", (Object c) -> c);
    }

    void neverCalledWithRequestData(String v) throws Exception {
        // ok: java-ldap-injection
        ldapTemplate.search("ou=people", "(uid=" + v + ")", (Object c) -> c);
    }
}

class LdapInjectionFlowDao {
    private LdapTemplate ldapTemplate;

    void exec(String v) throws Exception {
        // ruleid: java-ldap-injection
        ldapTemplate.search("ou=people", "(uid=" + v + ")", (Object c) -> c);
    }
}

interface LdapInjectionFlowRepository {
    LdapInjectionFlowRecord findByKey(String key);
}

class LdapInjectionFlowRecord {
    private String label;

    private String note;

    public String getLabel() {
        return label;
    }

    public void setNote(String note) {
        this.note = note;
    }
}

class LdapInjectionFlowForm {
    private String value;

    public String getValue() {
        return value;
    }

    public void setValue(String value) {
        this.value = value;
    }
}

// --- OpenDJ / ForgeRock LDAP SDK ---
class LdapInjectionOpenDj {
    public Object byHeader(HttpServletRequest req, Connection conn) throws Exception {
        String number = req.getHeader("X-Msisdn");
        // ruleid: java-ldap-injection
        return conn.search(LDAPRequests.newSearchRequest("dc=example", SearchScope.WHOLE_SUBTREE, "(telephoneNumber=" + number + ")"));
    }

    public Object escaped(HttpServletRequest req, Connection conn) throws Exception {
        String number = req.getHeader("X-Msisdn");
        // ok: java-ldap-injection
        return conn.search(LDAPRequests.newSearchRequest("dc=example", SearchScope.WHOLE_SUBTREE, Filter.equality("telephoneNumber", number).toString()));
    }
}
