// Annotated test file for java-expression-injection. Deliberately vulnerable: do not run.
package com.example.el;

import groovy.lang.GroovyShell;
import javax.el.ELProcessor;
import javax.script.ScriptEngine;
import javax.script.ScriptEngineManager;
import javax.servlet.http.HttpServletRequest;
import ognl.Ognl;
import org.springframework.expression.Expression;
import org.springframework.expression.ExpressionParser;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.expression.spel.support.SimpleEvaluationContext;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;

public class CalcController {
    private final ExpressionParser parser = new SpelExpressionParser();

    @GetMapping("/calc")
    public Object spel(@RequestParam String expr) {
        // ruleid: java-expression-injection
        Expression e = parser.parseExpression(expr);
        return e.getValue();
    }

    @GetMapping("/greet")
    public Object spelTemplate(@RequestParam String name) {
        // ruleid: java-expression-injection
        return new SpelExpressionParser().parseExpression("'Hello ' + " + name).getValue();
    }

    public Object el(HttpServletRequest req) {
        ELProcessor elp = new ELProcessor();
        // ruleid: java-expression-injection
        return elp.eval(req.getParameter("formula"));
    }

    public Object ognl(@RequestParam String path, Object root) throws Exception {
        // ruleid: java-expression-injection
        return Ognl.getValue(path, root);
    }

    public Object js(@RequestParam String script) throws Exception {
        ScriptEngine engine = new ScriptEngineManager().getEngineByName("javascript");
        // ruleid: java-expression-injection
        return engine.eval(script);
    }

    public Object groovy(@RequestParam("code") String code) {
        GroovyShell shell = new GroovyShell();
        // ruleid: java-expression-injection
        return shell.evaluate(code);
    }

    // --- negatives ---

    public Object variable(@RequestParam String name) {
        SimpleEvaluationContext ctx = SimpleEvaluationContext.forReadOnlyDataBinding().build();
        ctx.setVariable("name", name);
        // ok: java-expression-injection
        return parser.parseExpression("'Hello ' + #name").getValue(ctx);
    }

    public Object constantScript(ScriptEngine engine, @RequestParam String n) throws Exception {
        engine.put("n", n);
        // ok: java-expression-injection
        return engine.eval("n * 2");
    }

    public Object fromConfig(String configuredRule) {
        // ok: java-expression-injection
        return parser.parseExpression(configuredRule).getValue();
    }

    public Object numeric(@RequestParam String n) {
        // ok: java-expression-injection
        return parser.parseExpression("1 + " + Integer.parseInt(n)).getValue();
    }
}

// Request inputs of JAX-RS / Quarkus / Micronaut / Vert.x / Javalin / Spark handlers.
class FrameworkSources_java_expression_injection {
    HttpServletResponse resp;
    JdbcTemplate jdbcTemplate;
    DirContext dirCtx;
    MongoCollection<Document> users;
    XPath xpathEngine;
    org.w3c.dom.Document doc;

    @GET
    @Path("/quarkus")
    public void quarkusQuery(@RestQuery String v) throws Exception {
        // ruleid: java-expression-injection
        new SpelExpressionParser().parseExpression(v).getValue();
    }

    @Get("/micronaut")
    public void micronautQuery(@QueryValue String v) throws Exception {
        // ruleid: java-expression-injection
        new SpelExpressionParser().parseExpression(v).getValue();
    }

    @POST
    @Consumes("text/plain")
    public void jaxrsEntity(String v) throws Exception {
        // ruleid: java-expression-injection
        new SpelExpressionParser().parseExpression(v).getValue();
    }

    public void jaxrsUriInfo(@Context UriInfo info) throws Exception {
        String v = info.getQueryParameters().getFirst("q");
        // ruleid: java-expression-injection
        new SpelExpressionParser().parseExpression(v).getValue();
    }

    public void micronautRequest(HttpRequest<?> request) throws Exception {
        String v = request.getParameters().get("q");
        // ruleid: java-expression-injection
        new SpelExpressionParser().parseExpression(v).getValue();
    }

    public void vertxParam(RoutingContext rc) throws Exception {
        String v = rc.request().getParam("q");
        // ruleid: java-expression-injection
        new SpelExpressionParser().parseExpression(v).getValue();
    }

    public void vertxJsonBody(RoutingContext rc) throws Exception {
        String v = rc.body().asJsonObject().getString("q");
        // ruleid: java-expression-injection
        new SpelExpressionParser().parseExpression(v).getValue();
    }

    public void vertxLambda(Router router) {
        router.get("/v").handler(ctx -> {
            String v = ctx.request().getParam("q");
            // ruleid: java-expression-injection
            new SpelExpressionParser().parseExpression(v).getValue();
        });
    }

    public void javalinLambda(Javalin app) {
        app.get("/j", ctx -> {
            String v = ctx.queryParam("q");
            // ruleid: java-expression-injection
            new SpelExpressionParser().parseExpression(v).getValue();
        });
    }

    public void sparkRoute(Request req) throws Exception {
        String v = req.queryParams("q");
        // ruleid: java-expression-injection
        new SpelExpressionParser().parseExpression(v).getValue();
    }

    @GET
    @Path("/count")
    public void numericParameter(int v) throws Exception {
        // ok: java-expression-injection
        new SpelExpressionParser().parseExpression(v).getValue();
    }

    public void configValue(RoutingContext rc, JsonObject config) throws Exception {
        String v = config.getString("q");
        // ok: java-expression-injection
        new SpelExpressionParser().parseExpression(v).getValue();
    }

    public void uriBuilderIsNotARequest() throws Exception {
        String v = UriComponentsBuilder.fromPath("/a").queryParam("x", "y").build().toString();
        // ok: java-expression-injection
        new SpelExpressionParser().parseExpression(v).getValue();
    }

    public void vertxNumeric(RoutingContext rc) throws Exception {
        int v = Integer.parseInt(rc.request().getParam("n"));
        // ok: java-expression-injection
        new SpelExpressionParser().parseExpression(v).getValue();
    }

    public void unannotatedHelper(String v) throws Exception {
        // ok: java-expression-injection
        new SpelExpressionParser().parseExpression(v).getValue();
    }
}

// Fully qualified engine types, safe evaluation of a constant expression with request data as a variable.
class Round5_java_expression_injection {
    public Object fqnScript(javax.servlet.http.HttpServletRequest request) throws Exception {
        javax.script.ScriptEngine engine = new javax.script.ScriptEngineManager().getEngineByName("nashorn");
        // ruleid: java-expression-injection
        return engine.eval(request.getParameter("formula"));
    }

    public Object fqnSpel(javax.servlet.http.HttpServletRequest request) {
        org.springframework.expression.ExpressionParser parser =
                new org.springframework.expression.spel.standard.SpelExpressionParser();
        // ruleid: java-expression-injection
        return parser.parseExpression(request.getParameter("filter")).getValue();
    }

    public Object dataOnly(javax.servlet.http.HttpServletRequest request) throws Exception {
        javax.script.ScriptEngine engine = new javax.script.ScriptEngineManager().getEngineByName("nashorn");
        engine.put("amount", request.getParameter("amount"));
        // ok: java-expression-injection
        return engine.eval("amount * 2");
    }

    public Object spelVariable(javax.servlet.http.HttpServletRequest request, ExpressionParser parser) {
        StandardEvaluationContext context = new StandardEvaluationContext();
        context.setVariable("name", request.getParameter("name"));
        // ok: java-expression-injection
        return parser.parseExpression("#name.length()").getValue(context);
    }
}
