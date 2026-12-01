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
