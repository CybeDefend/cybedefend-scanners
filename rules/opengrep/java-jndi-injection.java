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
class Extra_java_jndi_injection {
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

// --- Flows across methods and classes (inter-procedural analysis) ---

@RestController
class JndiInjectionFlowController {
    private JndiInjectionFlowService service;
    

    @GetMapping("/flow/service")
    public void throughServiceAndDao(@RequestParam String value) throws Exception {
        service.run(value);
    }

    @GetMapping("/flow/lookup-name")
    public void throughMethodNamedLikeALookup(@RequestParam String value) throws Exception {
        JndiInjectionFlowRecord record = service.findRecord(value);
        String label = service.getLabelByKey(value);
    }

    @GetMapping("/flow/record-helper")
    public void storedRecordPassedToHelper(@RequestParam String value) throws Exception {
        service.storedRecordPassedToHelper(value);
        service.storedRecordPassedInline(value);
    }

    @PostMapping("/flow/form")
    public void throughFormObject(@RequestBody JndiInjectionFlowForm form) throws Exception {
        service.runForm(form);
    }

    @GetMapping("/flow/bean")
    public void beanFilledFromRequest(@RequestParam String value) throws Exception {
        JndiInjectionFlowForm form = new JndiInjectionFlowForm();
        form.setValue(value);
        // Known limit: the class is in the project and its accessor reads the
        // field without "this.", which the inter-file analysis does not tie to
        // the object. Found without --enable-interfile.
        // todoruleid: java-jndi-injection
        new InitialContext().lookup(form.getValue());
    }

    @GetMapping("/flow/built")
    public void valueBuiltByHelper(@RequestParam String value) throws Exception {
        String built = service.decorate(value);
        // ruleid: java-jndi-injection
        new InitialContext().lookup(built);
    }

    @GetMapping("/flow/constant")
    public void constantReturnedByHelper(@RequestParam String value) throws Exception {
        String fixed = service.fixedFor(value);
        // ok: java-jndi-injection
        new InitialContext().lookup(fixed);
    }

    @GetMapping("/flow/number")
    public void numberParsedInCallee(@RequestParam String value) throws Exception {
        service.runNumber(value);
    }

    @GetMapping("/flow/record")
    public void storedRecordFromRepository(@RequestParam String value) throws Exception {
        JndiInjectionFlowRecord record = service.findRecord(value);
        record.setNote(value);
        // ok: java-jndi-injection
        new InitialContext().lookup(record.getLabel());
    }
}

class JndiInjectionFlowService {
    private JndiInjectionFlowDao dao;
    private JndiInjectionFlowRepository repository;
    

    void run(String v) throws Exception {
        dao.exec(v.trim());
    }

    void storedRecordPassedToHelper(String key) throws Exception {
        JndiInjectionFlowRecord record = repository.selectRecordByKey(key);
        // ok: java-jndi-injection
        new InitialContext().lookup(labelOf(record));
    }

    void storedRecordPassedInline(String key) throws Exception {
        useRecord(repository.findByKey(key));
    }

    private void useRecord(JndiInjectionFlowRecord record) throws Exception {
        // ok: java-jndi-injection
        new InitialContext().lookup(record.getLabel());
    }

    private String labelOf(JndiInjectionFlowRecord record) {
        return record.getLabel();
    }

    JndiInjectionFlowRecord findRecord(String key) throws Exception {
        // ruleid: java-jndi-injection
        new InitialContext().lookup(key);
        return repository.findByKey(key);
    }

    String getLabelByKey(String key) throws Exception {
        // ruleid: java-jndi-injection
        new InitialContext().lookup(key);
        return repository.findByKey(key).getLabel();
    }

    void runForm(JndiInjectionFlowForm form) throws Exception {
        // ruleid: java-jndi-injection
        new InitialContext().lookup(form.getValue());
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
        // ok: java-jndi-injection
        new InitialContext().lookup(String.valueOf(n));
    }

    void neverCalledWithRequestData(String v) throws Exception {
        // ok: java-jndi-injection
        new InitialContext().lookup(v);
    }
}

class JndiInjectionFlowDao {
    

    void exec(String v) throws Exception {
        // ruleid: java-jndi-injection
        new InitialContext().lookup(v);
    }
}

interface JndiInjectionFlowRepository {
    JndiInjectionFlowRecord findByKey(String key);
}

class JndiInjectionFlowRecord {
    private String label;

    private String note;

    public String getLabel() {
        return label;
    }

    public void setNote(String note) {
        this.note = note;
    }
}

class JndiInjectionFlowForm {
    private String value;

    public String getValue() {
        return value;
    }

    public void setValue(String value) {
        this.value = value;
    }
}

// --- RMI registry and JMX addresses ---

class JndiInjectionRmiAndJmx {
    @GetMapping("/rmi")
    public Object rmi(@RequestParam String address) throws Exception {
        // ruleid: java-jndi-injection
        return Naming.lookup(address);
    }

    @GetMapping("/jmx")
    public Object jmx(@RequestParam String address) throws Exception {
        // ruleid: java-jndi-injection
        return JMXConnectorFactory.connect(new JMXServiceURL(address));
    }

    @GetMapping("/jmx-fixed")
    public Object jmxFixed(@RequestParam String label) throws Exception {
        // ok: java-jndi-injection
        return JMXConnectorFactory.connect(new JMXServiceURL("service:jmx:rmi:///jndi/rmi://localhost:9010/jmxrmi"));
    }
}
