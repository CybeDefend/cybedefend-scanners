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
