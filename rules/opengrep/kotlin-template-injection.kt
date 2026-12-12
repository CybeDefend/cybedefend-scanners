// Annotated test file for kotlin-template-injection. Deliberately vulnerable: do not run.
package com.example.tpl

import com.hubspot.jinjava.Jinjava
import freemarker.cache.StringTemplateLoader
import freemarker.template.Configuration
import freemarker.template.Template
import groovy.text.SimpleTemplateEngine
import io.ktor.server.application.*
import io.ktor.server.request.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import io.pebbletemplates.pebble.PebbleEngine
import java.io.StringReader
import java.io.StringWriter
import org.springframework.web.bind.annotation.*
import org.thymeleaf.TemplateEngine
import org.thymeleaf.context.Context

@RestController
class TemplateController(private val templateEngine: TemplateEngine) {
    private val cfg = Configuration(Configuration.VERSION_2_3_32)
    private val pebble = PebbleEngine.Builder().build()
    private val jinjava = Jinjava()
    private val views = mapOf("a" to "views/a", "b" to "views/b")

    @PostMapping("/preview")
    fun preview(@RequestBody body: String): String {
        // ruleid: kotlin-template-injection
        val t = Template("preview", StringReader(body), cfg)
        val out = StringWriter()
        t.process(emptyMap<String, Any>(), out)
        return out.toString()
    }

    @GetMapping("/greet")
    fun greet(@RequestParam name: String): String {
        // ruleid: kotlin-template-injection
        return Template("greet", "<p>Hello $name</p>", cfg).toString()
    }

    @GetMapping("/loader")
    fun loader(@RequestParam tpl: String) {
        val loader = StringTemplateLoader()
        // ruleid: kotlin-template-injection
        loader.putTemplate("custom", tpl)
    }

    @GetMapping("/thymeleaf")
    fun thymeleaf(@RequestParam view: String): String {
        // ruleid: kotlin-template-injection
        return templateEngine.process(view, Context())
    }

    @GetMapping("/pebble")
    fun pebble(@RequestParam("t") tpl: String): String {
        val w = StringWriter()
        // ruleid: kotlin-template-injection
        pebble.getLiteralTemplate(tpl).evaluate(w)
        return w.toString()
    }

    @GetMapping("/jinjava")
    fun jinja(@RequestHeader("X-Template") tpl: String): String {
        // ruleid: kotlin-template-injection
        return jinjava.render(tpl, emptyMap<String, Any>())
    }

    @GetMapping("/model")
    fun model(@RequestParam name: String): String {
        val ctx = Context()
        ctx.setVariable("name", name)
        // ok: kotlin-template-injection
        val a = templateEngine.process("greeting", ctx)
        // ok: kotlin-template-injection
        val b = jinjava.render("Hello {{ name }}", mapOf("name" to name))
        // ok: kotlin-template-injection
        val t = Template("greet", StringReader("<p>Hello \${name}</p>"), cfg)
        return a + b + t
    }

    @GetMapping("/mapped")
    fun mapped(@RequestParam view: String): String {
        val chosen = views[view] ?: "views/a"
        // ok: kotlin-template-injection
        return templateEngine.process(chosen, Context())
    }

    @GetMapping("/count")
    fun count(@RequestParam n: String): String {
        // ok: kotlin-template-injection
        return templateEngine.process("page-" + n.toInt(), Context())
    }
}

fun Application.templates() {
    routing {
        post("/render") {
            val src = call.receiveText()
            // ruleid: kotlin-template-injection
            val tpl = SimpleTemplateEngine().createTemplate(src)
            call.respondText(tpl.make(emptyMap<String, Any>()).toString())
        }
    }
}

// --- Adversarial cases ---
@RestController
class ExtraTemplates(private val configuration: Configuration) {
    @PostMapping("/r5/preview")
    fun preview(@RequestBody body: String): String {
        // ruleid: kotlin-template-injection
        val template = Template("preview", StringReader(body), configuration)
        return StringWriter().also { template.process(emptyMap<String, Any>(), it) }.toString()
    }

    @PostMapping("/r5/ok-data")
    fun dataOnly(@RequestBody name: String): String {
        // ok: kotlin-template-injection
        val template = configuration.getTemplate("welcome.ftl")
        return StringWriter().also { template.process(mapOf("name" to name), it) }.toString()
    }
}

// --- Flows that cross a function or a class (cross-file analysis) ---
@RestController
class TemplateInjectionFlowController(private val templateInjectionService: TemplateInjectionFlowService) {

    // The request value is handed to a private method of the controller.
    @GetMapping("/flow/private")
    fun viaPrivateMethod(@RequestBody input: String) {
        runPrivate(input)
    }

    private fun runPrivate(value: String) {
        // ruleid: kotlin-template-injection
        Template("preview", StringReader(value), cfg)
    }

    // The request value is handed to an injected service.
    @GetMapping("/flow/service")
    fun viaService(@RequestBody input: String) {
        templateInjectionService.apply(input)
    }

    // The request value is handed to a top-level function.
    @GetMapping("/flow/top-level")
    fun viaTopLevel(@RequestBody input: String) {
        templateInjectionTopLevel(input)
    }

    // Two calls deep, through a suspend function: controller -> service -> object.
    @GetMapping("/flow/two-calls")
    suspend fun viaTwoCalls(@RequestBody input: String) {
        templateInjectionService.forward(input)
    }

    // A helper that returns its argument keeps the taint.
    @GetMapping("/flow/identity")
    fun viaIdentity(@RequestBody input: String) {
        val same = unchanged(input)
        // ruleid: kotlin-template-injection
        Template("preview", StringReader(same), cfg)
    }

    private fun unchanged(s: String): String {
        return s
    }

    // A helper that returns a constant, whatever it was given, drops it.
    @GetMapping("/flow/constant")
    fun viaConstant(@RequestBody input: String) {
        val constant = constantValue(input)
        // ok: kotlin-template-injection
        Template("preview", StringReader(constant), cfg)
    }

    private fun constantValue(s: String): String {
        return "fixed"
    }

    // The called function converts the value to a number first.
    @GetMapping("/flow/parsed")
    fun viaParsed(@RequestBody input: String) {
        runParsed(input)
    }

    private fun runParsed(value: String) {
        val number = value.toInt()
        // ok: kotlin-template-injection
        Template("preview", StringReader(number.toString()), cfg)
    }

    // The record the service looked up is stored data, but the flow into the
    // lookup itself is followed.
    @GetMapping("/flow/lookup")
    fun viaLookup(@RequestBody input: String) {
        val record = templateInjectionService.findRecord(input)
        // ok: kotlin-template-injection
        Template("preview", StringReader(record.name), cfg)
    }
}

@Service
class TemplateInjectionFlowService {
    fun apply(value: String) {
        // ruleid: kotlin-template-injection
        Template("preview", StringReader(value), cfg)
    }

    suspend fun forward(value: String) {
        TemplateInjectionFlowHelper.run(value)
    }

    fun findRecord(key: String): FlowRecord {
        // ruleid: kotlin-template-injection
        Template("preview", StringReader(key), cfg)
        return FlowRecord("stored")
    }
}

object TemplateInjectionFlowHelper {
    fun run(value: String) {
        // ruleid: kotlin-template-injection
        Template("preview", StringReader(value), cfg)
    }
}

fun templateInjectionTopLevel(value: String) {
    // ruleid: kotlin-template-injection
    Template("preview", StringReader(value), cfg)
}

class FlowRecord(val name: String)
