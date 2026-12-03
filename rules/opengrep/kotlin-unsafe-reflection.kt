// Annotated test file for kotlin-unsafe-reflection. Deliberately vulnerable: do not run.
package com.example.reflection

import io.ktor.server.application.*
import io.ktor.server.request.*
import io.ktor.server.routing.*
import io.vertx.ext.web.RoutingContext
import jakarta.servlet.http.HttpServletRequest
import org.springframework.web.bind.annotation.*

interface Exporter { fun export(): String }
class CsvExporter : Exporter { override fun export() = "csv" }
class PdfExporter : Exporter { override fun export() = "pdf" }

@RestController
class ExportController {

    @GetMapping("/export")
    fun export(@RequestParam type: String): String {
        // ruleid: kotlin-unsafe-reflection
        val cls = Class.forName(type)
        return (cls.getDeclaredConstructor().newInstance() as Exporter).export()
    }

    @GetMapping("/export2")
    fun export2(@RequestParam format: String): String {
        // ruleid: kotlin-unsafe-reflection
        val cls = Class.forName("com.example.reflection.${format}Exporter")
        return (cls.getDeclaredConstructor().newInstance() as Exporter).export()
    }

    @GetMapping("/plugin")
    fun plugin(@RequestHeader("X-Plugin") name: String): Any {
        // ruleid: kotlin-unsafe-reflection
        return Thread.currentThread().contextClassLoader.loadClass(name).kotlin
    }

    @GetMapping("/plugin2")
    fun plugin2(@PathVariable name: String): Any {
        // ruleid: kotlin-unsafe-reflection
        return javaClass.classLoader.loadClass(name)
    }

    // --- negatives ---

    private val exporters: Map<String, () -> Exporter> = mapOf("csv" to ::CsvExporter, "pdf" to ::PdfExporter)

    @GetMapping("/export/ok")
    fun exportSafe(@RequestParam type: String): String {
        val factory = exporters[type] ?: error("unknown")
        // ok: kotlin-unsafe-reflection
        return factory().export()
    }

    @GetMapping("/export/when")
    fun exportWhen(@RequestParam type: String): String {
        val className = when (type) {
            "csv" -> "com.example.reflection.CsvExporter"
            else -> "com.example.reflection.PdfExporter"
        }
        // ok: kotlin-unsafe-reflection
        return (Class.forName(className).getDeclaredConstructor().newInstance() as Exporter).export()
    }

    @GetMapping("/driver")
    fun driver(): Any {
        // ok: kotlin-unsafe-reflection
        return Class.forName("org.postgresql.Driver")
    }

    fun fromConfig(driverClass: String): Any {
        // ok: kotlin-unsafe-reflection
        return Class.forName(driverClass)
    }

    @GetMapping("/resource")
    fun resource(@RequestParam name: String, loader: ResourceLoaderLike): Any {
        // ok: kotlin-unsafe-reflection
        return loader.load(name)
    }
}

fun servlet(request: HttpServletRequest) {
    val handler = request.getParameter("handler")
    // ruleid: kotlin-unsafe-reflection
    Class.forName(handler, true, ClassLoader.getSystemClassLoader())
}

fun Application.reflectionRoutes() {
    routing {
        get("/ktor/{cls}") {
            val name = call.parameters["cls"]
            // ruleid: kotlin-unsafe-reflection
            val k = Class.forName(name).kotlin
        }
    }
}

fun vertxHandler(ctx: RoutingContext) {
    val name = ctx.request().getParam("cls")
    // ruleid: kotlin-unsafe-reflection
    Class.forName(name)
}

interface ResourceLoaderLike { fun load(name: String): Any }

// --- Adversarial cases ---
@RestController
class Round5Plugins {
    @GetMapping("/r5/kclass")
    fun javaClassByName(@RequestParam type: String): Any {
        // ruleid: kotlin-unsafe-reflection
        return Class.forName(type).getDeclaredConstructor().newInstance()
    }

    @GetMapping("/r5/loader")
    fun contextLoader(@RequestParam type: String): Class<*> {
        // ruleid: kotlin-unsafe-reflection
        return Thread.currentThread().contextClassLoader.loadClass(type)
    }

    @GetMapping("/r5/ok-when")
    fun mappedType(@RequestParam type: String): Any {
        val className = when (type) {
            "csv" -> "com.example.export.CsvExporter"
            "json" -> "com.example.export.JsonExporter"
            else -> throw IllegalArgumentException("unknown exporter")
        }
        // ok: kotlin-unsafe-reflection
        return Class.forName(className).getDeclaredConstructor().newInstance()
    }

    @GetMapping("/r5/ok-map")
    fun constantMap(@RequestParam type: String): Any {
        val className = EXPORTERS[type] ?: throw IllegalArgumentException("unknown exporter")
        // ok: kotlin-unsafe-reflection
        return Class.forName(className).getDeclaredConstructor().newInstance()
    }

    @GetMapping("/r5/ok-allow")
    fun allowlisted(@RequestParam type: String): Any {
        require(type in allowedExporters) { "unknown exporter" }
        // ok: kotlin-unsafe-reflection
        return Class.forName(type).getDeclaredConstructor().newInstance()
    }

    fun driver(config: DatabaseConfig) {
        // ok: kotlin-unsafe-reflection
        Class.forName(config.driverClassName)
    }

    companion object {
        val EXPORTERS = mapOf("csv" to "com.example.export.CsvExporter")
    }
}
