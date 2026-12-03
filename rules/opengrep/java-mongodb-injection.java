// Annotated test file for java-mongodb-injection. Deliberately vulnerable: do not run.
package com.example.mongo;

import com.mongodb.BasicDBObject;
import com.mongodb.client.MongoCollection;
import com.mongodb.client.model.Filters;
import javax.servlet.http.HttpServletRequest;
import org.bson.Document;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.query.BasicQuery;
import org.springframework.data.mongodb.core.query.Criteria;
import org.springframework.data.mongodb.core.query.Query;
import org.springframework.web.bind.annotation.RequestParam;

public class UserRepo {
    private MongoCollection<Document> users;
    private MongoTemplate template;

    public Object byJson(@RequestParam String filter) {
        // ruleid: java-mongodb-injection
        return users.find(Document.parse(filter)).first();
    }

    public Object login(HttpServletRequest req) {
        String q = "{ user: '" + req.getParameter("user") + "', pass: '" + req.getParameter("pass") + "' }";
        // ruleid: java-mongodb-injection
        return template.findOne(new BasicQuery(q), Object.class);
    }

    public Object where(@RequestParam String name) {
        // ruleid: java-mongodb-injection
        return users.find(new BasicDBObject("$where", "this.name == '" + name + "'")).first();
    }

    public Object filtersWhere(@RequestParam String js) {
        // ruleid: java-mongodb-injection
        return users.find(Filters.where(js)).first();
    }

    // --- negatives ---

    public Object typed(@RequestParam String name) {
        // ok: java-mongodb-injection
        return users.find(Filters.eq("name", name)).first();
    }

    public Object criteria(@RequestParam String name) {
        // ok: java-mongodb-injection
        return template.findOne(Query.query(Criteria.where("name").is(name)), Object.class);
    }

    public Object fieldValue(@RequestParam String name) {
        // ok: java-mongodb-injection
        return users.find(new BasicDBObject("name", name)).first();
    }

    public Object constant() {
        // ok: java-mongodb-injection
        return users.find(Document.parse("{ active: true }")).first();
    }
}

// Request inputs of JAX-RS / Quarkus / Micronaut / Vert.x / Javalin / Spark handlers.
class FrameworkSources_java_mongodb_injection {
    HttpServletResponse resp;
    JdbcTemplate jdbcTemplate;
    DirContext dirCtx;
    MongoCollection<Document> users;
    XPath xpathEngine;
    org.w3c.dom.Document doc;

    @GET
    @Path("/quarkus")
    public void quarkusQuery(@RestQuery String v) throws Exception {
        // ruleid: java-mongodb-injection
        users.find(Document.parse(v)).first();
    }

    @Get("/micronaut")
    public void micronautQuery(@QueryValue String v) throws Exception {
        // ruleid: java-mongodb-injection
        users.find(Document.parse(v)).first();
    }

    @POST
    @Consumes("text/plain")
    public void jaxrsEntity(String v) throws Exception {
        // ruleid: java-mongodb-injection
        users.find(Document.parse(v)).first();
    }

    public void jaxrsUriInfo(@Context UriInfo info) throws Exception {
        String v = info.getQueryParameters().getFirst("q");
        // ruleid: java-mongodb-injection
        users.find(Document.parse(v)).first();
    }

    public void micronautRequest(HttpRequest<?> request) throws Exception {
        String v = request.getParameters().get("q");
        // ruleid: java-mongodb-injection
        users.find(Document.parse(v)).first();
    }

    public void vertxParam(RoutingContext rc) throws Exception {
        String v = rc.request().getParam("q");
        // ruleid: java-mongodb-injection
        users.find(Document.parse(v)).first();
    }

    public void vertxJsonBody(RoutingContext rc) throws Exception {
        String v = rc.body().asJsonObject().getString("q");
        // ruleid: java-mongodb-injection
        users.find(Document.parse(v)).first();
    }

    public void vertxLambda(Router router) {
        router.get("/v").handler(ctx -> {
            String v = ctx.request().getParam("q");
            // ruleid: java-mongodb-injection
            users.find(Document.parse(v)).first();
        });
    }

    public void javalinLambda(Javalin app) {
        app.get("/j", ctx -> {
            String v = ctx.queryParam("q");
            // ruleid: java-mongodb-injection
            users.find(Document.parse(v)).first();
        });
    }

    public void sparkRoute(Request req) throws Exception {
        String v = req.queryParams("q");
        // ruleid: java-mongodb-injection
        users.find(Document.parse(v)).first();
    }

    @GET
    @Path("/count")
    public void numericParameter(int v) throws Exception {
        // ok: java-mongodb-injection
        users.find(Document.parse(v)).first();
    }

    public void configValue(RoutingContext rc, JsonObject config) throws Exception {
        String v = config.getString("q");
        // ok: java-mongodb-injection
        users.find(Document.parse(v)).first();
    }

    public void uriBuilderIsNotARequest() throws Exception {
        String v = UriComponentsBuilder.fromPath("/a").queryParam("x", "y").build().toString();
        // ok: java-mongodb-injection
        users.find(Document.parse(v)).first();
    }

    public void vertxNumeric(RoutingContext rc) throws Exception {
        int v = Integer.parseInt(rc.request().getParam("n"));
        // ok: java-mongodb-injection
        users.find(Document.parse(v)).first();
    }

    public void unannotatedHelper(String v) throws Exception {
        // ok: java-mongodb-injection
        users.find(Document.parse(v)).first();
    }
}

// Adversarial cases (fully qualified names, look-alikes, safe twins).
class Round5_java_mongodb_injection {
    void queries(javax.servlet.http.HttpServletRequest req, MongoCollection<Document> c) {
        String n = req.getParameter("n");
        // ruleid: java-mongodb-injection
        c.find(org.bson.Document.parse("{name: '" + n + "'}"));
        // ruleid: java-mongodb-injection
        c.find(new org.bson.Document("$where", "this.name == '" + n + "'"));
        // ok: java-mongodb-injection
        c.find(Filters.eq("name", n));
        // ok: java-mongodb-injection
        c.find(new org.bson.Document("name", n));
        // ok: java-mongodb-injection
        c.find(org.bson.Document.parse("{active: true}"));
    }
}
