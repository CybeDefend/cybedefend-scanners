// Annotated test file for kotlin-expression-injection. Deliberately vulnerable: do not run.
package com.example.expr

import groovy.lang.GroovyShell
import io.ktor.server.application.*
import io.ktor.server.request.*
import io.ktor.server.routing.*
import io.quarkus.runtime.annotations.*
import jakarta.el.ELProcessor
import jakarta.servlet.http.HttpServletRequest
import jakarta.ws.rs.POST
import jakarta.ws.rs.Path
import javax.script.ScriptEngineManager
import org.apache.commons.jexl3.JexlBuilder
import org.jboss.resteasy.reactive.RestForm
import org.mvel2.MVEL
import org.springframework.expression.spel.standard.SpelExpressionParser
import org.springframework.expression.spel.support.SimpleEvaluationContext
import org.springframework.web.bind.annotation.*

data class Rule(val name: String, val condition: String)

@RestController
class CalcController {
    private val parser = SpelExpressionParser()

    @GetMapping("/calc")
    fun calc(@RequestParam expr: String): Any? {
        // ruleid: kotlin-expression-injection
        return parser.parseExpression(expr).value
    }

    @PostMapping("/rule")
    fun rule(@RequestBody rule: Rule): Any? {
        // ruleid: kotlin-expression-injection
        return SpelExpressionParser().parseExpression("#root.${rule.condition}").getValue(rule)
    }

    @GetMapping("/script")
    fun script(@RequestParam code: String): Any? {
        val engine = ScriptEngineManager().getEngineByName("javascript")
        // ruleid: kotlin-expression-injection
        return engine.eval(code)
    }

    @GetMapping("/script2")
    fun script2(@RequestParam code: String): Any? {
        // ruleid: kotlin-expression-injection
        return ScriptEngineManager().getEngineByExtension("kts").eval("val x = $code")
    }

    @GetMapping("/groovy")
    fun groovy(@RequestHeader("X-Script") src: String): Any? {
        // ruleid: kotlin-expression-injection
        return GroovyShell().evaluate(src)
    }

    @GetMapping("/mvel")
    fun mvel(@RequestParam e: String): Any? {
        // ruleid: kotlin-expression-injection
        return MVEL.eval(e, mapOf<String, Any>())
    }

    @GetMapping("/jexl")
    fun jexl(@RequestParam e: String): Any? {
        val jexl = JexlBuilder().create()
        // ruleid: kotlin-expression-injection
        return jexl.createExpression(e).evaluate(null)
    }

    @GetMapping("/el")
    fun el(@RequestParam e: String): Any? {
        val elProcessor = ELProcessor()
        // ruleid: kotlin-expression-injection
        return elProcessor.eval(e)
    }

    // --- negatives ---

    @GetMapping("/calc/ok")
    fun calcSafe(@RequestParam name: String): Any? {
        val ctx = SimpleEvaluationContext.forReadOnlyDataBinding().build()
        ctx.setVariable("name", name)
        // ok: kotlin-expression-injection
        return parser.parseExpression("'Hello ' + #name").getValue(ctx)
    }

    @GetMapping("/calc/num")
    fun calcNumber(@RequestParam n: Int): Any? {
        // ok: kotlin-expression-injection
        return parser.parseExpression("$n * 2").value
    }

    @GetMapping("/script/ok")
    fun scriptSafe(@RequestParam x: String): Any? {
        val engine = ScriptEngineManager().getEngineByName("javascript")
        engine.put("x", x)
        // ok: kotlin-expression-injection
        return engine.eval("x.length")
    }

    fun internal(expression: String): Any? {
        // ok: kotlin-expression-injection
        return parser.parseExpression(expression).value
    }

    @GetMapping("/markdown")
    fun markdown(@RequestParam text: String, markdownProcessor: MarkdownProcessor): String {
        // ok: kotlin-expression-injection
        return markdownProcessor.parse(text)
    }

    @GetMapping("/search")
    fun search(@RequestParam q: String, searchEngine: SearchEngine): Any {
        // ok: kotlin-expression-injection
        return searchEngine.query(q)
    }
}

fun servlet(request: HttpServletRequest) {
    val formula = request.getParameter("formula")
    // ruleid: kotlin-expression-injection
    SpelExpressionParser().parseExpression(formula).value
}

fun Application.exprRoutes() {
    routing {
        post("/ktor/eval") {
            val body = call.receiveText()
            val shell = GroovyShell()
            // ruleid: kotlin-expression-injection
            shell.evaluate(body)
        }
        get("/ktor/spel") {
            val e = call.request.queryParameters["e"]
            val p = SpelExpressionParser()
            // ruleid: kotlin-expression-injection
            p.parseExpression(e)
        }
    }
}

@Path("/q")
class QuarkusResource {
    @POST
    fun evaluate(@RestForm expression: String): Any? {
        // ruleid: kotlin-expression-injection
        return SpelExpressionParser().parseExpression(expression).value
    }
}

interface MarkdownProcessor { fun parse(text: String): String }
interface SearchEngine { fun query(q: String): Any }

// --- Adversarial cases ---
@RestController
class ExtraExpressions(private val parser: SpelExpressionParser) {
    @GetMapping("/r5/spel")
    fun evaluate(@RequestParam filter: String): Any? =
        // ruleid: kotlin-expression-injection
        parser.parseExpression("items.?[$filter]").getValue(StandardEvaluationContext())

    @GetMapping("/r5/ok-variable")
    fun variable(@RequestParam min: String): Any? {
        val context = SimpleEvaluationContext.forReadOnlyDataBinding().build()
        context.setVariable("min", min)
        // ok: kotlin-expression-injection
        return parser.parseExpression("items.?[price > #min]").getValue(context)
    }
}

// --- Flows that cross a function or a class (cross-file analysis) ---
@RestController
class ExpressionInjectionFlowController(private val expressionInjectionService: ExpressionInjectionFlowService) {

    // The request value is handed to a private method of the controller.
    @GetMapping("/flow/private")
    fun viaPrivateMethod(@RequestParam input: String) {
        runPrivate(input)
    }

    private fun runPrivate(value: String) {
        // ruleid: kotlin-expression-injection
        parser.parseExpression(value).value
    }

    // The request value is handed to an injected service.
    @GetMapping("/flow/service")
    fun viaService(@RequestParam input: String) {
        expressionInjectionService.apply(input)
    }

    // The request value is handed to a top-level function.
    @GetMapping("/flow/top-level")
    fun viaTopLevel(@RequestParam input: String) {
        expressionInjectionTopLevel(input)
    }

    // Two calls deep, through a suspend function: controller -> service -> object.
    @GetMapping("/flow/two-calls")
    suspend fun viaTwoCalls(@RequestParam input: String) {
        expressionInjectionService.forward(input)
    }

    // A helper that returns its argument keeps the taint.
    @GetMapping("/flow/identity")
    fun viaIdentity(@RequestParam input: String) {
        val same = unchanged(input)
        // ruleid: kotlin-expression-injection
        parser.parseExpression(same).value
    }

    private fun unchanged(s: String): String {
        return s
    }

    // A helper that returns a constant, whatever it was given, drops it.
    @GetMapping("/flow/constant")
    fun viaConstant(@RequestParam input: String) {
        val constant = constantValue(input)
        // ok: kotlin-expression-injection
        parser.parseExpression(constant).value
    }

    private fun constantValue(s: String): String {
        return "fixed"
    }

    // The called function converts the value to a number first.
    @GetMapping("/flow/parsed")
    fun viaParsed(@RequestParam input: String) {
        runParsed(input)
    }

    private fun runParsed(value: String) {
        val number = value.toInt()
        // ok: kotlin-expression-injection
        parser.parseExpression(number.toString()).value
    }

    // The record the service looked up is stored data, but the flow into the
    // lookup itself is followed.
    @GetMapping("/flow/lookup")
    fun viaLookup(@RequestParam input: String) {
        val record = expressionInjectionService.findRecord(input)
        // ok: kotlin-expression-injection
        parser.parseExpression(record.name).value
    }
}

@Service
class ExpressionInjectionFlowService {
    fun apply(value: String) {
        // ruleid: kotlin-expression-injection
        parser.parseExpression(value).value
    }

    suspend fun forward(value: String) {
        ExpressionInjectionFlowHelper.run(value)
    }

    fun findRecord(key: String): FlowRecord {
        // ruleid: kotlin-expression-injection
        parser.parseExpression(key).value
        return FlowRecord("stored")
    }
}

object ExpressionInjectionFlowHelper {
    fun run(value: String) {
        // ruleid: kotlin-expression-injection
        parser.parseExpression(value).value
    }
}

fun expressionInjectionTopLevel(value: String) {
    // ruleid: kotlin-expression-injection
    parser.parseExpression(value).value
}

class FlowRecord(val name: String)
