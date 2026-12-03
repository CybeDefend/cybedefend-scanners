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
class Round5Templates(private val configuration: Configuration) {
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
