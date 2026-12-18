// Annotated test file for kotlin-jndi-injection. Deliberately vulnerable: do not run.
package com.example.jndi

import io.ktor.server.application.*
import io.ktor.server.request.*
import io.ktor.server.routing.*
import io.micronaut.http.annotation.Controller
import io.micronaut.http.annotation.Get
import io.micronaut.http.annotation.QueryValue
import jakarta.servlet.http.HttpServletRequest
import javax.naming.Context
import javax.naming.InitialContext
import javax.sql.DataSource
import org.springframework.jndi.JndiTemplate
import org.springframework.web.bind.annotation.*

@RestController
class DataSourceController(private val jndiTemplate: JndiTemplate) {

    @GetMapping("/ds")
    fun dataSource(@RequestParam name: String): Any {
        val ctx = InitialContext()
        // ruleid: kotlin-jndi-injection
        return ctx.lookup(name)
    }

    @GetMapping("/ds2")
    fun dataSource2(@RequestHeader("X-Resource") resource: String): Any {
        // ruleid: kotlin-jndi-injection
        return InitialContext().lookup(resource)
    }

    @GetMapping("/ds3")
    fun dataSource3(@RequestParam url: String): DataSource {
        // ruleid: kotlin-jndi-injection
        return jndiTemplate.lookup(url, DataSource::class.java)
    }

    @GetMapping("/ds4")
    fun dataSource4(@CookieValue("res") res: String): Any {
        // ruleid: kotlin-jndi-injection
        return InitialContext.doLookup<Any>(res)
    }

    @GetMapping("/ds5")
    fun dataSource5(@RequestParam name: String): Any {
        val ctx: Context = InitialContext()
        // ruleid: kotlin-jndi-injection
        return ctx.lookup("$name")
    }

    // --- negatives ---

    @GetMapping("/ds/fixed")
    fun fixedPrefix(@RequestParam name: String): Any {
        val ctx = InitialContext()
        // ok: kotlin-jndi-injection
        return ctx.lookup("java:comp/env/jdbc/$name")
    }

    @GetMapping("/ds/concat")
    fun fixedConcat(@RequestParam name: String): Any {
        // ok: kotlin-jndi-injection
        return InitialContext().lookup("java:comp/env/" + name)
    }

    @GetMapping("/ds/allow")
    fun allowlisted(@RequestParam name: String): Any {
        val jndiName = when (name) {
            "orders" -> "java:comp/env/jdbc/orders"
            else -> "java:comp/env/jdbc/default"
        }
        // ok: kotlin-jndi-injection
        return InitialContext().lookup(jndiName)
    }

    @GetMapping("/ds/constant")
    fun constant(): Any {
        // ok: kotlin-jndi-injection
        return InitialContext().lookup("java:comp/env/jdbc/main")
    }

    fun fromConfig(configured: String): Any {
        // ok: kotlin-jndi-injection
        return InitialContext().lookup(configured)
    }

    @GetMapping("/dns")
    fun dns(@RequestParam host: String, resolver: DnsResolver): Any {
        // ok: kotlin-jndi-injection
        return resolver.lookup(host)
    }

    @GetMapping("/map")
    fun map(@RequestParam key: String, registry: Map<String, Any>): Any? {
        // ok: kotlin-jndi-injection
        return registry[key]
    }
}

fun servlet(request: HttpServletRequest) {
    val name = request.getParameter("name")
    val context = InitialContext()
    // ruleid: kotlin-jndi-injection
    context.lookup(name)
}

fun Application.jndiRoutes() {
    routing {
        get("/ktor/jndi") {
            val target = call.request.queryParameters["target"]
            // ruleid: kotlin-jndi-injection
            InitialContext().lookup(target)
        }
    }
}

@Controller("/mn")
class MicronautJndi {
    @Get("/lookup")
    fun lookup(@QueryValue name: String): Any {
        val namingContext = InitialContext()
        // ruleid: kotlin-jndi-injection
        return namingContext.lookup(name)
    }
}

interface DnsResolver { fun lookup(host: String): Any }

// --- Adversarial cases ---
@RestController
class ExtraNaming(private val context: Context) {
    @GetMapping("/r5/jndi")
    fun template(@RequestParam resource: String): Any =
        // ruleid: kotlin-jndi-injection
        JndiTemplate().lookup(resource)

    @GetMapping("/r5/jndi-ok")
    fun mapped(@RequestParam resource: String): Any {
        val name = when (resource) {
            "orders" -> "java:comp/env/jdbc/orders"
            else -> "java:comp/env/jdbc/main"
        }
        // ok: kotlin-jndi-injection
        return context.lookup(name)
    }

    fun configured(properties: DataSourceProperties): Any =
        // ok: kotlin-jndi-injection
        context.lookup(properties.jndiName)
}

// --- Flows that cross a function or a class (cross-file analysis) ---
@RestController
class JndiInjectionFlowController(private val jndiInjectionService: JndiInjectionFlowService) {

    // The request value is handed to a private method of the controller.
    @GetMapping("/flow/private")
    fun viaPrivateMethod(@RequestParam input: String) {
        runPrivate(input)
    }

    private fun runPrivate(value: String) {
        // ruleid: kotlin-jndi-injection
        InitialContext().lookup(value)
    }

    // The request value is handed to an injected service.
    @GetMapping("/flow/service")
    fun viaService(@RequestParam input: String) {
        jndiInjectionService.apply(input)
    }

    // The request value is handed to a top-level function.
    @GetMapping("/flow/top-level")
    fun viaTopLevel(@RequestParam input: String) {
        jndiInjectionTopLevel(input)
    }

    // Two calls deep, through a suspend function: controller -> service -> object.
    @GetMapping("/flow/two-calls")
    suspend fun viaTwoCalls(@RequestParam input: String) {
        jndiInjectionService.forward(input)
    }

    // A helper that returns its argument keeps the taint.
    @GetMapping("/flow/identity")
    fun viaIdentity(@RequestParam input: String) {
        val same = unchanged(input)
        // ruleid: kotlin-jndi-injection
        InitialContext().lookup(same)
    }

    private fun unchanged(s: String): String {
        return s
    }

    // A helper that returns a constant, whatever it was given, drops it.
    @GetMapping("/flow/constant")
    fun viaConstant(@RequestParam input: String) {
        val constant = constantValue(input)
        // ok: kotlin-jndi-injection
        InitialContext().lookup(constant)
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
        // ok: kotlin-jndi-injection
        InitialContext().lookup(number.toString())
    }

    // The record the service looked up is stored data, but the flow into the
    // lookup itself is followed.
    @GetMapping("/flow/lookup")
    fun viaLookup(@RequestParam input: String) {
        val record = jndiInjectionService.findRecord(input)
        // ok: kotlin-jndi-injection
        InitialContext().lookup(record.name)
    }
}

@Service
class JndiInjectionFlowService {
    fun apply(value: String) {
        // ruleid: kotlin-jndi-injection
        InitialContext().lookup(value)
    }

    suspend fun forward(value: String) {
        JndiInjectionFlowHelper.run(value)
    }

    fun findRecord(key: String): FlowRecord {
        // ruleid: kotlin-jndi-injection
        InitialContext().lookup(key)
        return FlowRecord("stored")
    }
}

object JndiInjectionFlowHelper {
    fun run(value: String) {
        // ruleid: kotlin-jndi-injection
        InitialContext().lookup(value)
    }
}

fun jndiInjectionTopLevel(value: String) {
    // ruleid: kotlin-jndi-injection
    InitialContext().lookup(value)
}

class FlowRecord(val name: String)
