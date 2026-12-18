// Annotated test file for java-sql-injection. Deliberately vulnerable: do not run.
package com.example.sqli;

import com.amazonaws.services.lambda.runtime.events.APIGatewayProxyRequestEvent;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.List;
import java.util.Map;
import javax.persistence.EntityManager;
import javax.persistence.criteria.CriteriaBuilder;
import javax.persistence.criteria.CriteriaQuery;
import javax.persistence.criteria.Root;
import javax.servlet.http.HttpServletRequest;
import org.hibernate.Session;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class UserController {
    private JdbcTemplate jdbcTemplate;
    private EntityManager em;
    private Connection connection;
    private static final String TABLE = "users";

    @GetMapping("/a")
    public List<Map<String, Object>> direct(@RequestParam("name") String name) {
        // ruleid: java-sql-injection
        return jdbcTemplate.queryForList("SELECT * FROM users WHERE name = '" + name + "'");
    }

    @GetMapping("/b")
    public void viaVariable(@RequestParam String name) throws Exception {
        String sql = "DELETE FROM users WHERE name = '" + name + "'";
        Statement st = connection.createStatement();
        // ruleid: java-sql-injection
        st.executeUpdate(sql);
    }

    @GetMapping("/c")
    public Object format(@RequestParam(name = "sort", required = false) String sort) {
        // ruleid: java-sql-injection
        return em.createQuery(String.format("SELECT u FROM User u ORDER BY %s", sort)).getResultList();
    }

    @GetMapping("/d")
    public Object builder(@RequestParam String city) throws Exception {
        StringBuilder sb = new StringBuilder("SELECT * FROM users WHERE city = '");
        sb.append(city).append("'");
        // ruleid: java-sql-injection
        PreparedStatement ps = connection.prepareStatement(sb.toString());
        return ps.executeQuery();
    }

    @GetMapping("/e")
    public Object body(@RequestBody UserFilter filter, Session session) {
        // ruleid: java-sql-injection
        return session.createQuery("from User where email = '" + filter.getEmail() + "'").list();
    }

    public Object nativeQuery(@PathVariable("id") String id) {
        // ruleid: java-sql-injection
        return em.createNativeQuery("SELECT * FROM users WHERE id = " + id).getResultList();
    }

    public void servlet(HttpServletRequest request) throws Exception {
        String user = request.getParameter("user");
        Statement st = connection.createStatement();
        // ruleid: java-sql-injection
        ResultSet rs = st.executeQuery("SELECT * FROM accounts WHERE owner = '" + user + "'");
    }

    // --- negatives ---

    @GetMapping("/ok1")
    public List<Map<String, Object>> bound(@RequestParam String name) {
        // ok: java-sql-injection
        return jdbcTemplate.queryForList("SELECT * FROM users WHERE name = ?", name);
    }

    public Object preparedOk(@RequestParam String name) throws Exception {
        // ok: java-sql-injection
        PreparedStatement ps = connection.prepareStatement("SELECT * FROM users WHERE name = ?");
        ps.setString(1, name);
        return ps.executeQuery();
    }

    public Object jpaParam(@RequestParam String email) {
        // ok: java-sql-injection
        return em.createQuery("SELECT u FROM User u WHERE u.email = :email").setParameter("email", email).getResultList();
    }

    public Object numeric(@PathVariable Long id) {
        // ok: java-sql-injection
        return em.createNativeQuery("SELECT * FROM users WHERE id = " + id).getResultList();
    }

    public Object parsed(@RequestParam String page) throws Exception {
        int p = Integer.parseInt(page);
        // ok: java-sql-injection
        return connection.createStatement().executeQuery("SELECT * FROM users LIMIT 10 OFFSET " + (p * 10));
    }

    public Object constantTable() throws Exception {
        // ok: java-sql-injection
        return connection.createStatement().executeQuery("SELECT COUNT(*) FROM " + TABLE);
    }

    public Object notFromRequest(String internalName) throws Exception {
        // ok: java-sql-injection
        return connection.createStatement().executeQuery("SELECT * FROM " + internalName);
    }

    public Object criteria(@RequestParam String name) {
        CriteriaBuilder cb = em.getCriteriaBuilder();
        CriteriaQuery<User> cq = cb.createQuery(User.class);
        Root<User> root = cq.from(User.class);
        // ok: java-sql-injection
        return em.createQuery(cq.where(cb.equal(root.get("name"), name))).getResultList();
    }

    public void unrelatedExecute(@RequestParam String task, java.util.concurrent.Executor executor) {
        // ok: java-sql-injection
        executor.execute(() -> System.out.println(task));
    }
    public Object lookupThenQuery(@RequestParam String tenantId) throws Exception {
        Tenant tenant = tenantRepository.getTenant(tenantId);
        // ok: java-sql-injection
        return connection.createStatement().executeQuery("SELECT * FROM " + tenant.getSchemaName() + ".users");
    }

    public Object lookupByFinder(@RequestParam String code) throws Exception {
        Country c = countries.findByCode(code);
        // ok: java-sql-injection
        return connection.createStatement().executeQuery("SELECT * FROM cities WHERE region = '" + c.getRegion() + "'");
    }


    public Object lambda(APIGatewayProxyRequestEvent event) throws Exception {
        String id = event.getQueryStringParameters().get("id");
        // ruleid: java-sql-injection
        return connection.createStatement().executeQuery("SELECT * FROM orders WHERE id = '" + id + "'");
    }

}

// Request inputs of JAX-RS / Quarkus / Micronaut / Vert.x / Javalin / Spark handlers.
class FrameworkSources_java_sql_injection {
    HttpServletResponse resp;
    JdbcTemplate jdbcTemplate;
    DirContext dirCtx;
    MongoCollection<Document> users;
    XPath xpathEngine;
    org.w3c.dom.Document doc;

    @GET
    @Path("/quarkus")
    public void quarkusQuery(@RestQuery String v) throws Exception {
        // ruleid: java-sql-injection
        jdbcTemplate.queryForList("SELECT * FROM t WHERE n = '" + v + "'");
    }

    @Get("/micronaut")
    public void micronautQuery(@QueryValue String v) throws Exception {
        // ruleid: java-sql-injection
        jdbcTemplate.queryForList("SELECT * FROM t WHERE n = '" + v + "'");
    }

    @POST
    @Consumes("text/plain")
    public void jaxrsEntity(String v) throws Exception {
        // ruleid: java-sql-injection
        jdbcTemplate.queryForList("SELECT * FROM t WHERE n = '" + v + "'");
    }

    public void jaxrsUriInfo(@Context UriInfo info) throws Exception {
        String v = info.getQueryParameters().getFirst("q");
        // ruleid: java-sql-injection
        jdbcTemplate.queryForList("SELECT * FROM t WHERE n = '" + v + "'");
    }

    public void micronautRequest(HttpRequest<?> request) throws Exception {
        String v = request.getParameters().get("q");
        // ruleid: java-sql-injection
        jdbcTemplate.queryForList("SELECT * FROM t WHERE n = '" + v + "'");
    }

    public void vertxParam(RoutingContext rc) throws Exception {
        String v = rc.request().getParam("q");
        // ruleid: java-sql-injection
        jdbcTemplate.queryForList("SELECT * FROM t WHERE n = '" + v + "'");
    }

    public void vertxJsonBody(RoutingContext rc) throws Exception {
        String v = rc.body().asJsonObject().getString("q");
        // ruleid: java-sql-injection
        jdbcTemplate.queryForList("SELECT * FROM t WHERE n = '" + v + "'");
    }

    public void vertxLambda(Router router) {
        router.get("/v").handler(ctx -> {
            String v = ctx.request().getParam("q");
            // ruleid: java-sql-injection
            jdbcTemplate.queryForList("SELECT * FROM t WHERE n = '" + v + "'");
        });
    }

    public void javalinLambda(Javalin app) {
        app.get("/j", ctx -> {
            String v = ctx.queryParam("q");
            // ruleid: java-sql-injection
            jdbcTemplate.queryForList("SELECT * FROM t WHERE n = '" + v + "'");
        });
    }

    public void sparkRoute(Request req) throws Exception {
        String v = req.queryParams("q");
        // ruleid: java-sql-injection
        jdbcTemplate.queryForList("SELECT * FROM t WHERE n = '" + v + "'");
    }

    @GET
    @Path("/count")
    public void numericParameter(int v) throws Exception {
        // ok: java-sql-injection
        jdbcTemplate.queryForList("SELECT * FROM t WHERE n = '" + v + "'");
    }

    public void configValue(RoutingContext rc, JsonObject config) throws Exception {
        String v = config.getString("q");
        // ok: java-sql-injection
        jdbcTemplate.queryForList("SELECT * FROM t WHERE n = '" + v + "'");
    }

    public void uriBuilderIsNotARequest() throws Exception {
        String v = UriComponentsBuilder.fromPath("/a").queryParam("x", "y").build().toString();
        // ok: java-sql-injection
        jdbcTemplate.queryForList("SELECT * FROM t WHERE n = '" + v + "'");
    }

    public void vertxNumeric(RoutingContext rc) throws Exception {
        int v = Integer.parseInt(rc.request().getParam("n"));
        // ok: java-sql-injection
        jdbcTemplate.queryForList("SELECT * FROM t WHERE n = '" + v + "'");
    }

    public void unannotatedHelper(String v) throws Exception {
        // ok: java-sql-injection
        jdbcTemplate.queryForList("SELECT * FROM t WHERE n = '" + v + "'");
    }
}

// Fully qualified JDBC types, Spring JDBC reached without a typed receiver,
// conditions collected in a list, request names and enumerations.
class Extra_java_sql_injection {
    static org.springframework.jdbc.core.JdbcTemplate JDBCtemplate;

    public void fqnStatement(javax.servlet.http.HttpServletRequest request, java.sql.Connection connection)
            throws Exception {
        String param = request.getParameter("p");
        String sql = "SELECT * from USERS where USERNAME='foo' and PASSWORD='" + param + "'";
        java.sql.Statement statement = connection.createStatement();
        // ruleid: java-sql-injection
        statement.execute(sql, java.sql.Statement.RETURN_GENERATED_KEYS);
        // ruleid: java-sql-injection
        statement.addBatch(sql);
        // ruleid: java-sql-injection
        java.sql.PreparedStatement ps = connection.prepareStatement(sql, java.sql.ResultSet.TYPE_FORWARD_ONLY, java.sql.ResultSet.CONCUR_READ_ONLY);
        // ruleid: java-sql-injection
        java.sql.CallableStatement cs = connection.prepareCall("{call " + param + "}");
    }

    public void staticTemplateField(javax.servlet.http.HttpServletRequest request) {
        String sql = "SELECT userid from USERS where PASSWORD='" + request.getParameter("p") + "'";
        // ruleid: java-sql-injection
        Long a = Holder.JDBCtemplate.queryForObject(sql, Long.class);
        // ruleid: java-sql-injection
        java.util.List<java.util.Map<String, Object>> b = Holder.JDBCtemplate.queryForList(sql);
        // ruleid: java-sql-injection
        Holder.JDBCtemplate.batchUpdate(sql);
        // ruleid: java-sql-injection
        Holder.JDBCtemplate.execute(sql);
        // ruleid: java-sql-injection
        Holder.JDBCtemplate.query(sql, new ColumnMapRowMapper());
    }

    public void daoSupport(javax.servlet.http.HttpServletRequest request) {
        String sql = "UPDATE users SET role = '" + request.getParameter("role") + "'";
        // ruleid: java-sql-injection
        getJdbcTemplate().update(sql);
        // ruleid: java-sql-injection
        this.namedParameterJdbcTemplate.query(sql, new java.util.HashMap<String, Object>(), new ColumnMapRowMapper());
    }

    public void conditionsList(javax.servlet.http.HttpServletRequest request, java.sql.Connection connection)
            throws Exception {
        java.util.List<String> conditions = new java.util.ArrayList<>();
        conditions.add("active = 1");
        conditions.add("name = '" + request.getParameter("name") + "'");
        String sql = "SELECT * FROM users WHERE " + String.join(" AND ", conditions);
        // ruleid: java-sql-injection
        connection.createStatement().executeQuery(sql);
    }

    public void parameterNames(javax.servlet.http.HttpServletRequest request, java.sql.Connection connection)
            throws Exception {
        java.util.Enumeration<String> names = request.getParameterNames();
        while (names.hasMoreElements()) {
            String column = names.nextElement();
            // ruleid: java-sql-injection
            connection.createStatement().executeQuery("SELECT " + column + " FROM users");
        }
    }

    public void boundParametersOnly(javax.servlet.http.HttpServletRequest request) {
        String name = request.getParameter("name");
        // ok: java-sql-injection
        Holder.JDBCtemplate.queryForObject("SELECT id FROM users WHERE name = ?", Long.class, name);
        // ok: java-sql-injection
        getJdbcTemplate().update("UPDATE users SET name = ? WHERE id = 1", name);
        java.util.List<Object> args = new java.util.ArrayList<>();
        args.add(name);
        // ok: java-sql-injection
        Holder.JDBCtemplate.queryForList("SELECT id FROM users WHERE name = ?", args.toArray());
    }

    public void lookAlikeReceivers(javax.servlet.http.HttpServletRequest request, SearchClient search, Runner runner) {
        String q = request.getParameter("q");
        // ok: java-sql-injection
        search.query(q, 10);
        // ok: java-sql-injection
        runner.execute(q);
        // ok: java-sql-injection
        search.update(q, "x");
    }
}

// --- Flows across methods and classes (inter-procedural analysis) ---

@RestController
class SqlInjectionFlowController {
    private SqlInjectionFlowService service;
    private JdbcTemplate jdbcTemplate;

    @GetMapping("/flow/service")
    public void throughServiceAndDao(@RequestParam String value) throws Exception {
        service.run(value);
    }

    @GetMapping("/flow/lookup-name")
    public void throughMethodNamedLikeALookup(@RequestParam String value) throws Exception {
        SqlInjectionFlowRecord record = service.findRecord(value);
        String label = service.getLabelByKey(value);
    }

    @GetMapping("/flow/record-helper")
    public void storedRecordPassedToHelper(@RequestParam String value) throws Exception {
        service.storedRecordPassedToHelper(value);
        service.storedRecordPassedInline(value);
    }

    @PostMapping("/flow/form")
    public void throughFormObject(@RequestBody SqlInjectionFlowForm form) throws Exception {
        service.runForm(form);
    }

    @GetMapping("/flow/bean")
    public void beanFilledFromRequest(@RequestParam String value) throws Exception {
        SqlInjectionFlowForm form = new SqlInjectionFlowForm();
        form.setValue(value);
        // Known limit: the class is in the project and its accessor reads the
        // field without "this.", which the inter-file analysis does not tie to
        // the object. Found without --enable-interfile.
        // todoruleid: java-sql-injection
        jdbcTemplate.queryForList("SELECT * FROM items WHERE owner = '" + form.getValue() + "'");
    }

    @GetMapping("/flow/built")
    public void valueBuiltByHelper(@RequestParam String value) throws Exception {
        String built = service.decorate(value);
        // ruleid: java-sql-injection
        jdbcTemplate.queryForList("SELECT * FROM items WHERE owner = '" + built + "'");
    }

    @GetMapping("/flow/constant")
    public void constantReturnedByHelper(@RequestParam String value) throws Exception {
        String fixed = service.fixedFor(value);
        // ok: java-sql-injection
        jdbcTemplate.queryForList("SELECT * FROM items WHERE owner = '" + fixed + "'");
    }

    @GetMapping("/flow/number")
    public void numberParsedInCallee(@RequestParam String value) throws Exception {
        service.runNumber(value);
    }

    @GetMapping("/flow/record")
    public void storedRecordFromRepository(@RequestParam String value) throws Exception {
        SqlInjectionFlowRecord record = service.findRecord(value);
        record.setNote(value);
        // ok: java-sql-injection
        jdbcTemplate.queryForList("SELECT * FROM items WHERE owner = '" + record.getLabel() + "'");
    }
}

class SqlInjectionFlowService {
    private SqlInjectionFlowDao dao;
    private SqlInjectionFlowRepository repository;
    private JdbcTemplate jdbcTemplate;

    void run(String v) throws Exception {
        dao.exec(v.trim());
    }

    void storedRecordPassedToHelper(String key) throws Exception {
        SqlInjectionFlowRecord record = repository.selectRecordByKey(key);
        // ok: java-sql-injection
        jdbcTemplate.queryForList("SELECT * FROM items WHERE owner = '" + labelOf(record) + "'");
    }

    void storedRecordPassedInline(String key) throws Exception {
        useRecord(repository.findByKey(key));
    }

    private void useRecord(SqlInjectionFlowRecord record) throws Exception {
        // ok: java-sql-injection
        jdbcTemplate.queryForList("SELECT * FROM items WHERE owner = '" + record.getLabel() + "'");
    }

    private String labelOf(SqlInjectionFlowRecord record) {
        return record.getLabel();
    }

    SqlInjectionFlowRecord findRecord(String key) throws Exception {
        // ruleid: java-sql-injection
        jdbcTemplate.queryForList("SELECT * FROM items WHERE owner = '" + key + "'");
        return repository.findByKey(key);
    }

    String getLabelByKey(String key) throws Exception {
        // ruleid: java-sql-injection
        jdbcTemplate.queryForList("SELECT * FROM items WHERE owner = '" + key + "'");
        return repository.findByKey(key).getLabel();
    }

    void runForm(SqlInjectionFlowForm form) throws Exception {
        // ruleid: java-sql-injection
        jdbcTemplate.queryForList("SELECT * FROM items WHERE owner = '" + form.getValue() + "'");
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
        // ok: java-sql-injection
        jdbcTemplate.queryForList("SELECT * FROM items WHERE owner = '" + String.valueOf(n) + "'");
    }

    void neverCalledWithRequestData(String v) throws Exception {
        // ok: java-sql-injection
        jdbcTemplate.queryForList("SELECT * FROM items WHERE owner = '" + v + "'");
    }
}

class SqlInjectionFlowDao {
    private JdbcTemplate jdbcTemplate;

    void exec(String v) throws Exception {
        // ruleid: java-sql-injection
        jdbcTemplate.queryForList("SELECT * FROM items WHERE owner = '" + v + "'");
    }
}

interface SqlInjectionFlowRepository {
    SqlInjectionFlowRecord findByKey(String key);
}

class SqlInjectionFlowRecord {
    private String label;

    private String note;

    public String getLabel() {
        return label;
    }

    public void setNote(String note) {
        this.note = note;
    }
}

class SqlInjectionFlowForm {
    private String value;

    public String getValue() {
        return value;
    }

    public void setValue(String value) {
        this.value = value;
    }
}

// --- Login name handed over by Spring Security, PostgreSQL COPY ---
class SqlInjectionUserDetailsService {
    private java.sql.Connection connection;

    public Object loadUserByUsername(String username) throws Exception {
        java.sql.Statement st = connection.createStatement();
        // ruleid: java-sql-injection
        return st.executeQuery("select * from users where name = '" + username + "'");
    }

    public Object loadUserByUsernameBound(String username) throws Exception {
        // ok: java-sql-injection
        java.sql.PreparedStatement ps = connection.prepareStatement("select * from users where name = ?");
        ps.setString(1, username);
        return ps.executeQuery();
    }

    public void export(@RequestParam String columns, CopyManager copyManager, java.io.OutputStream out) throws Exception {
        // ruleid: java-sql-injection
        copyManager.copyOut("COPY (select " + columns + " from datapoint) TO STDOUT", out);
    }
}

// --- Query manager with a language argument, text built by a Formatter ---
class SqlInjectionQueryManager {
    public Object search(@RequestParam String orderField, QueryManager queryManager) throws Exception {
        Formatter f = new Formatter();
        f.format("select doc.name from Doc doc order by doc.%s", orderField);
        // ruleid: java-sql-injection
        return queryManager.createQuery(f.toString(), Query.HQL).execute();
    }

    public Object searchFixed(@RequestParam String name, QueryManager queryManager) throws Exception {
        // ok: java-sql-injection
        return queryManager.createQuery("select doc.name from Doc doc where doc.name = :name", Query.HQL)
                .bindValue("name", name).execute();
    }

    public Object cypher(@RequestParam String label, TransactionContext tx) {
        // ruleid: java-sql-injection
        return tx.run("MATCH (n:" + label + ") RETURN n").list();
    }

    public Object cypherFixed(@RequestParam String name, TransactionContext tx) {
        // ok: java-sql-injection
        return tx.run("MATCH (n:Person {name: $name}) RETURN n", Map.of("name", name)).list();
    }
}

// --- Every character outside a short list is removed ---
class SqlInjectionAllowListStrip {
    public Object status(@RequestParam String pattern, Statement stmt) throws SQLException {
        String safePattern = pattern.replaceAll("[^a-zA-Z0-9_%]", "");
        // ok: java-sql-injection
        return stmt.executeQuery("SHOW GLOBAL STATUS LIKE '" + safePattern + "'");
    }

    public Object statusQuoteKept(@RequestParam String pattern, Statement stmt) throws SQLException {
        String trimmed = pattern.replaceAll("[^a-zA-Z0-9_%' ]", "");
        // ruleid: java-sql-injection
        return stmt.executeQuery("SHOW GLOBAL STATUS LIKE '" + trimmed + "'");
    }
}

// --- Struts 2: the properties of an action are request parameters ---

class SqlInjectionStrutsAction extends ActionSupport {
    private String customer;
    private String region;
    private DataSource dataSource;

    public void setCustomer(String customer) { this.customer = customer; }

    public void setDataSource(DataSource dataSource) { this.dataSource = dataSource; }

    public String execute() throws Exception {
        try (Connection c = dataSource.getConnection(); Statement st = c.createStatement()) {
            // ruleid: java-sql-injection
            st.executeQuery("SELECT * FROM orders WHERE customer = '" + customer + "'");
            // ok: java-sql-injection
            st.executeQuery("SELECT * FROM orders WHERE region = '" + region + "'");
        }
        return SUCCESS;
    }
}

class SqlInjectionPlainBean extends ReportBase {
    private String customer;
    private DataSource dataSource;

    public void setCustomer(String customer) { this.customer = customer; }

    public void run() throws Exception {
        try (Connection c = dataSource.getConnection(); Statement st = c.createStatement()) {
            // ok: java-sql-injection
            st.executeQuery("SELECT * FROM orders WHERE customer = '" + customer + "'");
        }
    }
}

// --- GraphQL arguments (Spring for GraphQL, Netflix DGS) ---

class SqlInjectionGraphQl {
    private JdbcTemplate jdbcTemplate;

    @QueryMapping
    public List<Map<String, Object>> books(@Argument String author) {
        // ruleid: java-sql-injection
        return jdbcTemplate.queryForList("SELECT * FROM books WHERE author = '" + author + "'");
    }

    @DgsQuery
    public List<Map<String, Object>> shows(@InputArgument String title) {
        // ruleid: java-sql-injection
        return jdbcTemplate.queryForList("SELECT * FROM shows WHERE title = '" + title + "'");
    }

    @DgsQuery
    public List<Map<String, Object>> showsBound(@InputArgument String title) {
        // ok: java-sql-injection
        return jdbcTemplate.queryForList("SELECT * FROM shows WHERE title = ?", title);
    }
}

// --- A request wrapper of the project read through a keyed getter ---

class SqlRequestWrapper {
    private HttpServletRequest request;

    SqlRequestWrapper(HttpServletRequest request) {
        this.request = request;
    }

    String getTheParameter(String name) {
        return request.getParameter(name);
    }

    String getSetting(String key) {
        return "fixed";
    }
}

class SqlInjectionThroughRequestWrapper {
    void run(HttpServletRequest request, Statement st) throws Exception {
        SqlRequestWrapper wrapper = new SqlRequestWrapper(request);
        String name = wrapper.getTheParameter("name");
        // ruleid: java-sql-injection
        st.executeQuery("SELECT * FROM t WHERE n = '" + name + "'");
        String setting = wrapper.getSetting("name");
        // ok: java-sql-injection
        st.executeQuery("SELECT * FROM t WHERE n = '" + setting + "'");
    }
}
