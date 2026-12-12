// Annotated test file for kotlin-cors-origin-reflection. Deliberately vulnerable: do not run.
package com.example.cors

import io.ktor.http.HttpHeaders
import io.ktor.server.application.*
import io.ktor.server.request.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import io.vertx.ext.web.RoutingContext
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.springframework.http.ResponseEntity
import org.springframework.web.bind.annotation.*

@RestController
class ApiController {
    private val allowedOrigins = setOf("https://app.example.com", "https://admin.example.com")

    @GetMapping("/data")
    fun data(@RequestHeader("Origin") origin: String, response: HttpServletResponse): String {
        // ruleid: kotlin-cors-origin-reflection
        response.setHeader("Access-Control-Allow-Origin", origin)
        response.setHeader("Access-Control-Allow-Credentials", "true")
        return "secret"
    }

    @GetMapping("/data2")
    fun data2(@RequestHeader(org.springframework.http.HttpHeaders.ORIGIN) origin: String?): ResponseEntity<String> {
        val headers = org.springframework.http.HttpHeaders()
        // ruleid: kotlin-cors-origin-reflection
        headers.accessControlAllowOrigin = origin
        return ResponseEntity("x", headers, 200)
    }

    @GetMapping("/data3")
    fun data3(@RequestHeader("Origin") origin: String, response: HttpServletResponse) {
        if (origin.isNotEmpty()) {
            // ruleid: kotlin-cors-origin-reflection
            response.addHeader(org.springframework.http.HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, origin)
        }
    }

    // --- negatives ---

    @GetMapping("/data/ok")
    fun dataSafe(@RequestHeader("Origin") origin: String, response: HttpServletResponse) {
        if (origin in allowedOrigins) {
            // ok: kotlin-cors-origin-reflection
            response.setHeader("Access-Control-Allow-Origin", origin)
        }
    }

    @GetMapping("/data/ok2")
    fun dataSafe2(@RequestHeader("Origin") origin: String, response: HttpServletResponse) {
        if (allowedOrigins.contains(origin)) {
            // ok: kotlin-cors-origin-reflection
            response.setHeader("Access-Control-Allow-Origin", origin)
        } else {
            response.status = 403
        }
    }

    @GetMapping("/data/ok3")
    fun dataSafe3(@RequestHeader("Origin") origin: String?, response: HttpServletResponse) {
        val allowed = origin?.takeIf { it in allowedOrigins }
        // ok: kotlin-cors-origin-reflection
        response.setHeader("Access-Control-Allow-Origin", allowed ?: "https://app.example.com")
    }

    @GetMapping("/data/ok4")
    fun dataStatic(response: HttpServletResponse) {
        // ok: kotlin-cors-origin-reflection
        response.setHeader("Access-Control-Allow-Origin", "https://app.example.com")
    }

    @GetMapping("/data/ok5")
    fun otherHeader(@RequestHeader("Origin") origin: String, response: HttpServletResponse) {
        // ok: kotlin-cors-origin-reflection
        response.setHeader("Vary", origin)
    }

    fun configured(configuredOrigin: String, response: HttpServletResponse) {
        // ok: kotlin-cors-origin-reflection
        response.setHeader("Access-Control-Allow-Origin", configuredOrigin)
    }
}

fun servletFilter(request: HttpServletRequest, response: HttpServletResponse) {
    val origin = request.getHeader("Origin")
    // ruleid: kotlin-cors-origin-reflection
    response.setHeader("Access-Control-Allow-Origin", origin)
}

fun Application.corsRoutes() {
    routing {
        get("/ktor/data") {
            val origin = call.request.headers[HttpHeaders.Origin]
            // ruleid: kotlin-cors-origin-reflection
            call.response.header(HttpHeaders.AccessControlAllowOrigin, origin ?: "*")
        }
        get("/ktor/ok") {
            val origin = call.request.header("Origin")
            if (origin != null && origin.endsWith(".example.com")) {
                // ok: kotlin-cors-origin-reflection
                call.response.header(HttpHeaders.AccessControlAllowOrigin, origin)
            }
        }
    }
}

fun vertx(ctx: RoutingContext) {
    val origin = ctx.request().getHeader("Origin")
    // ruleid: kotlin-cors-origin-reflection
    ctx.response().putHeader("Access-Control-Allow-Origin", origin)
}

// --- Adversarial cases ---
class ExtraCors {
    fun reflected(request: HttpServletRequest, response: HttpServletResponse) {
        val origin = request.getHeader("Origin")
        // ruleid: kotlin-cors-origin-reflection
        response.addHeader("Access-Control-Allow-Origin", origin)
    }

    fun allowlistedEarlyExit(request: HttpServletRequest, response: HttpServletResponse) {
        val origin = request.getHeader("Origin")
        if (origin !in allowedOrigins) return
        // ok: kotlin-cors-origin-reflection
        response.setHeader("Access-Control-Allow-Origin", origin)
    }

    fun constantOrigin(response: HttpServletResponse) {
        // ok: kotlin-cors-origin-reflection
        response.setHeader("Access-Control-Allow-Origin", "https://app.example.org")
    }
}

// --- Flows that cross a function or a class (cross-file analysis) ---
@RestController
class CorsOriginReflectionFlowController(private val corsOriginReflectionService: CorsOriginReflectionFlowService) {

    // The request value is handed to a private method of the controller.
    @GetMapping("/flow/private")
    fun viaPrivateMethod(@RequestHeader("Origin") input: String) {
        runPrivate(input)
    }

    private fun runPrivate(value: String) {
        // ruleid: kotlin-cors-origin-reflection
        response.setHeader("Access-Control-Allow-Origin", value)
    }

    // The request value is handed to an injected service.
    @GetMapping("/flow/service")
    fun viaService(@RequestHeader("Origin") input: String) {
        corsOriginReflectionService.apply(input)
    }

    // The request value is handed to a top-level function.
    @GetMapping("/flow/top-level")
    fun viaTopLevel(@RequestHeader("Origin") input: String) {
        corsOriginReflectionTopLevel(input)
    }

    // Two calls deep, through a suspend function: controller -> service -> object.
    @GetMapping("/flow/two-calls")
    suspend fun viaTwoCalls(@RequestHeader("Origin") input: String) {
        corsOriginReflectionService.forward(input)
    }

    // A helper that returns its argument keeps the taint.
    @GetMapping("/flow/identity")
    fun viaIdentity(@RequestHeader("Origin") input: String) {
        val same = unchanged(input)
        // ruleid: kotlin-cors-origin-reflection
        response.setHeader("Access-Control-Allow-Origin", same)
    }

    private fun unchanged(s: String): String {
        return s
    }

    // A helper that returns a constant, whatever it was given, drops it.
    @GetMapping("/flow/constant")
    fun viaConstant(@RequestHeader("Origin") input: String) {
        val constant = constantValue(input)
        // ok: kotlin-cors-origin-reflection
        response.setHeader("Access-Control-Allow-Origin", constant)
    }

    private fun constantValue(s: String): String {
        return "fixed"
    }

    // The called function converts the value to a number first.
    @GetMapping("/flow/parsed")
    fun viaParsed(@RequestHeader("Origin") input: String) {
        runParsed(input)
    }

    private fun runParsed(value: String) {
        val number = value.toInt()
        // ok: kotlin-cors-origin-reflection
        response.setHeader("Access-Control-Allow-Origin", number.toString())
    }

    // The record the service looked up is stored data, but the flow into the
    // lookup itself is followed.
    @GetMapping("/flow/lookup")
    fun viaLookup(@RequestHeader("Origin") input: String) {
        val record = corsOriginReflectionService.findRecord(input)
        // ok: kotlin-cors-origin-reflection
        response.setHeader("Access-Control-Allow-Origin", record.name)
    }
}

@Service
class CorsOriginReflectionFlowService {
    fun apply(value: String) {
        // ruleid: kotlin-cors-origin-reflection
        response.setHeader("Access-Control-Allow-Origin", value)
    }

    suspend fun forward(value: String) {
        CorsOriginReflectionFlowHelper.run(value)
    }

    fun findRecord(key: String): FlowRecord {
        // ruleid: kotlin-cors-origin-reflection
        response.setHeader("Access-Control-Allow-Origin", key)
        return FlowRecord("stored")
    }
}

object CorsOriginReflectionFlowHelper {
    fun run(value: String) {
        // ruleid: kotlin-cors-origin-reflection
        response.setHeader("Access-Control-Allow-Origin", value)
    }
}

fun corsOriginReflectionTopLevel(value: String) {
    // ruleid: kotlin-cors-origin-reflection
    response.setHeader("Access-Control-Allow-Origin", value)
}

class FlowRecord(val name: String)
