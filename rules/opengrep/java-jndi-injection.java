// Annotated test file for java-jndi-injection. Deliberately vulnerable: do not run.
package com.example.jndi;

import javax.naming.Context;
import javax.naming.InitialContext;
import javax.naming.directory.InitialDirContext;
import javax.servlet.http.HttpServletRequest;
import javax.sql.DataSource;
import javax.ws.rs.GET;
import javax.ws.rs.QueryParam;
import org.springframework.jndi.JndiTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class JndiController {
    private static final String DS_NAME = "java:comp/env/jdbc/main";
    private final JndiTemplate jndiTemplate = new JndiTemplate();

    @GetMapping("/resource")
    public Object resource(@RequestParam String name) throws Exception {
        InitialContext ctx = new InitialContext();
        // ruleid: java-jndi-injection
        return ctx.lookup(name);
    }

    public Object servlet(HttpServletRequest req) throws Exception {
        String dsn = req.getParameter("dsn");
        Context ctx = new InitialContext();
        // ruleid: java-jndi-injection
        return ctx.lookup("ldap://" + dsn + "/o=app");
    }

    public Object direct(HttpServletRequest req) throws Exception {
        // ruleid: java-jndi-injection
        return new InitialContext().lookup(req.getHeader("X-Resource"));
    }

    @GET
    public Object staticLookup(@QueryParam("q") String q) throws Exception {
        // ruleid: java-jndi-injection
        return InitialContext.doLookup(q);
    }

    @GetMapping("/template")
    public Object template(@RequestParam("bean") String bean) throws Exception {
        // ruleid: java-jndi-injection
        return jndiTemplate.lookup(bean, DataSource.class);
    }

    public Object dirContext(HttpServletRequest req) throws Exception {
        InitialDirContext dir = new InitialDirContext();
        String target = req.getParameter("target");
        // ruleid: java-jndi-injection
        return dir.lookup(target);
    }

    public Object constant() throws Exception {
        InitialContext ctx = new InitialContext();
        // ok: java-jndi-injection
        return ctx.lookup(DS_NAME);
    }

    public Object localNamespace(HttpServletRequest req) throws Exception {
        String name = req.getParameter("name");
        InitialContext ctx = new InitialContext();
        // ok: java-jndi-injection
        return ctx.lookup("java:comp/env/jdbc/" + name);
    }

    public Object allowlisted(@RequestParam String choice) throws Exception {
        String name = "primary".equals(choice) ? "java:comp/env/jdbc/primary" : "java:comp/env/jdbc/replica";
        InitialContext ctx = new InitialContext();
        // ok: java-jndi-injection
        return ctx.lookup(name);
    }

    public Object configured(java.util.Properties settings) throws Exception {
        InitialContext ctx = new InitialContext();
        // ok: java-jndi-injection
        return ctx.lookup(settings.getProperty("datasource.jndi"));
    }

    public Object numeric(HttpServletRequest req) throws Exception {
        int shard = Integer.parseInt(req.getParameter("shard"));
        InitialContext ctx = new InitialContext();
        // ok: java-jndi-injection
        return ctx.lookup("java:comp/env/jdbc/shard" + shard);
    }

    public Object unrelatedLookup(HttpServletRequest req, java.util.Map<String, Object> registry) {
        // ok: java-jndi-injection
        return registry.get(req.getParameter("key"));
    }
}

// Fully qualified JNDI types and names taken from a fixed namespace.
class Round5_java_jndi_injection {
    public Object fqn(javax.servlet.http.HttpServletRequest request) throws Exception {
        javax.naming.Context ctx = new javax.naming.InitialContext();
        // ruleid: java-jndi-injection
        Object a = ctx.lookup(request.getParameter("name"));
        // ruleid: java-jndi-injection
        return new javax.naming.InitialContext().lookup(request.getHeader("X-Resource"));
    }

    public Object fixedNamespace(javax.servlet.http.HttpServletRequest request) throws Exception {
        javax.naming.Context ctx = new javax.naming.InitialContext();
        // ok: java-jndi-injection
        return ctx.lookup("java:comp/env/jdbc/" + request.getParameter("ds"));
    }

    public Object constantName() throws Exception {
        // ok: java-jndi-injection
        return new javax.naming.InitialContext().lookup("java:comp/env/jdbc/main");
    }
}
