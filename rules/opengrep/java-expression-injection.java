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
class Extra_java_expression_injection {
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

// --- Flows across methods and classes (inter-procedural analysis) ---

@RestController
class ExpressionInjectionFlowController {
    private ExpressionInjectionFlowService service;
    

    @GetMapping("/flow/service")
    public void throughServiceAndDao(@RequestParam String value) throws Exception {
        service.run(value);
    }

    @GetMapping("/flow/lookup-name")
    public void throughMethodNamedLikeALookup(@RequestParam String value) throws Exception {
        ExpressionInjectionFlowRecord record = service.findRecord(value);
        String label = service.getLabelByKey(value);
    }

    @GetMapping("/flow/record-helper")
    public void storedRecordPassedToHelper(@RequestParam String value) throws Exception {
        service.storedRecordPassedToHelper(value);
        service.storedRecordPassedInline(value);
    }

    @PostMapping("/flow/form")
    public void throughFormObject(@RequestBody ExpressionInjectionFlowForm form) throws Exception {
        service.runForm(form);
    }

    @GetMapping("/flow/bean")
    public void beanFilledFromRequest(@RequestParam String value) throws Exception {
        ExpressionInjectionFlowForm form = new ExpressionInjectionFlowForm();
        form.setValue(value);
        // Known limit: the class is in the project and its accessor reads the
        // field without "this.", which the inter-file analysis does not tie to
        // the object. Found without --enable-interfile.
        // todoruleid: java-expression-injection
        new SpelExpressionParser().parseExpression(form.getValue()).getValue();
    }

    @GetMapping("/flow/built")
    public void valueBuiltByHelper(@RequestParam String value) throws Exception {
        String built = service.decorate(value);
        // ruleid: java-expression-injection
        new SpelExpressionParser().parseExpression(built).getValue();
    }

    @GetMapping("/flow/constant")
    public void constantReturnedByHelper(@RequestParam String value) throws Exception {
        String fixed = service.fixedFor(value);
        // ok: java-expression-injection
        new SpelExpressionParser().parseExpression(fixed).getValue();
    }

    @GetMapping("/flow/number")
    public void numberParsedInCallee(@RequestParam String value) throws Exception {
        service.runNumber(value);
    }

    @GetMapping("/flow/record")
    public void storedRecordFromRepository(@RequestParam String value) throws Exception {
        ExpressionInjectionFlowRecord record = service.findRecord(value);
        record.setNote(value);
        // ok: java-expression-injection
        new SpelExpressionParser().parseExpression(record.getLabel()).getValue();
    }
}

class ExpressionInjectionFlowService {
    private ExpressionInjectionFlowDao dao;
    private ExpressionInjectionFlowRepository repository;
    

    void run(String v) throws Exception {
        dao.exec(v.trim());
    }

    void storedRecordPassedToHelper(String key) throws Exception {
        ExpressionInjectionFlowRecord record = repository.selectRecordByKey(key);
        // ok: java-expression-injection
        new SpelExpressionParser().parseExpression(labelOf(record)).getValue();
    }

    void storedRecordPassedInline(String key) throws Exception {
        useRecord(repository.findByKey(key));
    }

    private void useRecord(ExpressionInjectionFlowRecord record) throws Exception {
        // ok: java-expression-injection
        new SpelExpressionParser().parseExpression(record.getLabel()).getValue();
    }

    private String labelOf(ExpressionInjectionFlowRecord record) {
        return record.getLabel();
    }

    ExpressionInjectionFlowRecord findRecord(String key) throws Exception {
        // ruleid: java-expression-injection
        new SpelExpressionParser().parseExpression(key).getValue();
        return repository.findByKey(key);
    }

    String getLabelByKey(String key) throws Exception {
        // ruleid: java-expression-injection
        new SpelExpressionParser().parseExpression(key).getValue();
        return repository.findByKey(key).getLabel();
    }

    void runForm(ExpressionInjectionFlowForm form) throws Exception {
        // ruleid: java-expression-injection
        new SpelExpressionParser().parseExpression(form.getValue()).getValue();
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
        // ok: java-expression-injection
        new SpelExpressionParser().parseExpression(String.valueOf(n)).getValue();
    }

    void neverCalledWithRequestData(String v) throws Exception {
        // ok: java-expression-injection
        new SpelExpressionParser().parseExpression(v).getValue();
    }
}

class ExpressionInjectionFlowDao {
    

    void exec(String v) throws Exception {
        // ruleid: java-expression-injection
        new SpelExpressionParser().parseExpression(v).getValue();
    }
}

interface ExpressionInjectionFlowRepository {
    ExpressionInjectionFlowRecord findByKey(String key);
}

class ExpressionInjectionFlowRecord {
    private String label;

    private String note;

    public String getLabel() {
        return label;
    }

    public void setNote(String note) {
        this.note = note;
    }
}

class ExpressionInjectionFlowForm {
    private String value;

    public String getValue() {
        return value;
    }

    public void setValue(String value) {
        this.value = value;
    }
}

// --- Janino ---
class ExpressionInjectionJanino {
    public Object compile(@RequestParam String body) throws Exception {
        ScriptEvaluator evaluator = new ScriptEvaluator();
        // ruleid: java-expression-injection
        evaluator.cook(body);
        return evaluator.evaluate(new Object[0]);
    }

    public Object constant() throws Exception {
        ScriptEvaluator evaluator = new ScriptEvaluator();
        // ok: java-expression-injection
        evaluator.cook("return 1 + 1;");
        return evaluator.evaluate(new Object[0]);
    }
}

// --- QLExpress ---
class ExpressionInjectionQlExpress {
    public Object run(@RequestParam String rule, ExpressRunner runner) throws Exception {
        // ruleid: java-expression-injection
        return runner.execute(rule, new DefaultContext<String, Object>(), null, true, false);
    }

    public Object runConstant(@RequestParam String amount, ExpressRunner runner) throws Exception {
        DefaultContext<String, Object> context = new DefaultContext<>();
        context.put("amount", amount);
        // ok: java-expression-injection
        return runner.execute("amount * 2", context, null, true, false);
    }
}

// --- Struts 2 OGNL helpers, Rhino, Aviator ---

class ExpressionInjectionOtherEngines {
    @GetMapping("/struts-text")
    public String strutsText(@RequestParam String message, ValueStack stack) {
        // ruleid: java-expression-injection
        return TextParseUtil.translateVariables(message, stack);
    }

    @GetMapping("/struts-stack")
    public Object strutsStack(@RequestParam String property, ValueStack stack) {
        // ruleid: java-expression-injection
        return stack.findValue(property);
    }

    @GetMapping("/rhino")
    public Object rhino(@RequestParam String script, org.mozilla.javascript.Context cx, Scriptable scope) {
        // ruleid: java-expression-injection
        return cx.evaluateString(scope, script, "request", 1, null);
    }

    @GetMapping("/aviator")
    public Object aviator(@RequestParam String formula) {
        // ruleid: java-expression-injection
        return AviatorEvaluator.execute(formula);
    }

    @GetMapping("/aviator-fixed")
    public Object aviatorFixed(@RequestParam String amount) {
        Map<String, Object> env = new HashMap<>();
        env.put("amount", amount);
        // ok: java-expression-injection
        return AviatorEvaluator.execute("amount * 1.2", env);
    }
}

// --- SQL user-defined functions ---

class ExpressionInjectionJexlUdf implements UDTF {
    private JexlScript script;

    @Override
    public void beforeStart(UDFParameters parameters, UDTFConfigurations configurations) {
        String expr = parameters.getString("expr");
        JexlEngine jexl = new JexlBuilder().create();
        // ruleid: java-expression-injection
        script = jexl.createScript(expr);
    }
}

class ExpressionInjectionHiveUdf extends UDF {
    public Text evaluate(Text formula) {
        // ruleid: java-expression-injection
        return new Text(String.valueOf(MVEL.eval(formula.toString())));
    }
}

class ExpressionInjectionNotAUdf extends ReportHelper {
    public Object evaluate(String formula) {
        // ok: java-expression-injection
        return MVEL.eval(formula);
    }
}
