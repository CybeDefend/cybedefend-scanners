// Annotated test file for kotlin-http-response-splitting. Deliberately vulnerable: do not run.
package com.example.splitting

import io.ktor.http.HttpHeaders
import io.ktor.server.application.*
import io.ktor.server.request.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import io.vertx.ext.web.RoutingContext
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import org.springframework.http.ContentDisposition
import org.springframework.http.ResponseEntity
import org.springframework.web.bind.annotation.*

@RestController
class DownloadController {

    @GetMapping("/download")
    fun download(@RequestParam file: String, response: HttpServletResponse) {
        // ruleid: kotlin-http-response-splitting
        response.setHeader("Content-Disposition", "attachment; filename=$file")
    }

    @GetMapping("/lang")
    fun lang(@RequestHeader("Accept-Language") lang: String, resp: HttpServletResponse) {
        // ruleid: kotlin-http-response-splitting
        resp.addHeader("Content-Language", lang)
    }

    @GetMapping("/entity")
    fun entity(@RequestParam tag: String): ResponseEntity<String> {
        // ruleid: kotlin-http-response-splitting
        return ResponseEntity.ok().header("X-Tag", tag).body("ok")
    }

    // --- negatives ---

    @GetMapping("/download/ok")
    fun downloadSafe(@RequestParam file: String, response: HttpServletResponse) {
        val cd = ContentDisposition.attachment().filename(file, StandardCharsets.UTF_8).build()
        // ok: kotlin-http-response-splitting
        response.setHeader("Content-Disposition", cd.toString())
    }

    @GetMapping("/download/stripped")
    fun downloadStripped(@RequestParam file: String, response: HttpServletResponse) {
        val clean = file.replace(Regex("[\\r\\n]"), "")
        // ok: kotlin-http-response-splitting
        response.setHeader("Content-Disposition", "attachment; filename=\"$clean\"")
    }

    @GetMapping("/download/encoded")
    fun downloadEncoded(@RequestParam file: String, response: HttpServletResponse) {
        // ok: kotlin-http-response-splitting
        response.setHeader("X-File", URLEncoder.encode(file, StandardCharsets.UTF_8))
    }

    @GetMapping("/count")
    fun count(@RequestParam n: Int, response: HttpServletResponse) {
        // ok: kotlin-http-response-splitting
        response.setHeader("X-Count", "$n")
    }

    @GetMapping("/redirect")
    fun redirect(@RequestParam next: String, response: HttpServletResponse) {
        // ok: kotlin-http-response-splitting
        response.setHeader("Location", next)
    }

    fun internal(value: String, response: HttpServletResponse) {
        // ok: kotlin-http-response-splitting
        response.setHeader("X-Internal", value)
    }

    @GetMapping("/outgoing")
    fun outgoing(@RequestParam token: String, builder: okhttp3.Request.Builder) {
        // ok: kotlin-http-response-splitting
        builder.header("Authorization", "Bearer $token")
    }
}

fun servlet(request: HttpServletRequest, response: HttpServletResponse) {
    val v = request.getParameter("v")
    // ruleid: kotlin-http-response-splitting
    response.setHeader("X-Version", v)
}

fun Application.headerRoutes() {
    routing {
        get("/ktor/h") {
            val name = call.request.queryParameters["name"]
            // ruleid: kotlin-http-response-splitting
            call.response.header(HttpHeaders.ContentDisposition, "attachment; filename=$name")
        }
    }
}

fun vertx(ctx: RoutingContext) {
    val etag = ctx.request().getHeader("If-None-Match")
    // ruleid: kotlin-http-response-splitting
    ctx.response().putHeader("X-Echo", etag)
}

// --- Adversarial cases ---
class ExtraHeaders {
    fun download(request: HttpServletRequest, response: HttpServletResponse) {
        val name = request.getParameter("name")
        // ruleid: kotlin-http-response-splitting
        response.setHeader("Content-Disposition", "attachment; filename=\"$name\"")
    }

    fun stripped(request: HttpServletRequest, response: HttpServletResponse) {
        val name = request.getParameter("name").replace(Regex("[\\r\\n]"), "")
        // ok: kotlin-http-response-splitting
        response.setHeader("Content-Disposition", "attachment; filename=\"$name\"")
    }

    fun encoded(request: HttpServletRequest, response: HttpServletResponse) {
        val name = URLEncoder.encode(request.getParameter("name"), "UTF-8")
        // ok: kotlin-http-response-splitting
        response.setHeader("Content-Disposition", "attachment; filename*=UTF-8''$name")
    }

    fun numeric(request: HttpServletRequest, response: HttpServletResponse) {
        val page = request.getParameter("page").toInt()
        // ok: kotlin-http-response-splitting
        response.setHeader("X-Page", page.toString())
    }

    fun constant(response: HttpServletResponse) {
        // ok: kotlin-http-response-splitting
        response.setHeader("Cache-Control", "no-store")
    }
}

// --- Flows that cross a function or a class (cross-file analysis) ---
@RestController
class HttpResponseSplittingFlowController(private val httpResponseSplittingService: HttpResponseSplittingFlowService) {

    // The request value is handed to a private method of the controller.
    @GetMapping("/flow/private")
    fun viaPrivateMethod(@RequestParam input: String) {
        runPrivate(input)
    }

    private fun runPrivate(value: String) {
        // ruleid: kotlin-http-response-splitting
        response.setHeader("Content-Disposition", "attachment; filename=" + value)
    }

    // The request value is handed to an injected service.
    @GetMapping("/flow/service")
    fun viaService(@RequestParam input: String) {
        httpResponseSplittingService.apply(input)
    }

    // The request value is handed to a top-level function.
    @GetMapping("/flow/top-level")
    fun viaTopLevel(@RequestParam input: String) {
        httpResponseSplittingTopLevel(input)
    }

    // Two calls deep, through a suspend function: controller -> service -> object.
    @GetMapping("/flow/two-calls")
    suspend fun viaTwoCalls(@RequestParam input: String) {
        httpResponseSplittingService.forward(input)
    }

    // A helper that returns its argument keeps the taint.
    @GetMapping("/flow/identity")
    fun viaIdentity(@RequestParam input: String) {
        val same = unchanged(input)
        // ruleid: kotlin-http-response-splitting
        response.setHeader("Content-Disposition", "attachment; filename=" + same)
    }

    private fun unchanged(s: String): String {
        return s
    }

    // A helper that returns a constant, whatever it was given, drops it.
    @GetMapping("/flow/constant")
    fun viaConstant(@RequestParam input: String) {
        val constant = constantValue(input)
        // ok: kotlin-http-response-splitting
        response.setHeader("Content-Disposition", "attachment; filename=" + constant)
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
        // ok: kotlin-http-response-splitting
        response.setHeader("Content-Disposition", "attachment; filename=" + number.toString())
    }

    // The record the service looked up is stored data, but the flow into the
    // lookup itself is followed.
    @GetMapping("/flow/lookup")
    fun viaLookup(@RequestParam input: String) {
        val record = httpResponseSplittingService.findRecord(input)
        // ok: kotlin-http-response-splitting
        response.setHeader("Content-Disposition", "attachment; filename=" + record.name)
    }
}

@Service
class HttpResponseSplittingFlowService {
    fun apply(value: String) {
        // ruleid: kotlin-http-response-splitting
        response.setHeader("Content-Disposition", "attachment; filename=" + value)
    }

    suspend fun forward(value: String) {
        HttpResponseSplittingFlowHelper.run(value)
    }

    fun findRecord(key: String): FlowRecord {
        // ruleid: kotlin-http-response-splitting
        response.setHeader("Content-Disposition", "attachment; filename=" + key)
        return FlowRecord("stored")
    }
}

object HttpResponseSplittingFlowHelper {
    fun run(value: String) {
        // ruleid: kotlin-http-response-splitting
        response.setHeader("Content-Disposition", "attachment; filename=" + value)
    }
}

fun httpResponseSplittingTopLevel(value: String) {
    // ruleid: kotlin-http-response-splitting
    response.setHeader("Content-Disposition", "attachment; filename=" + value)
}

class FlowRecord(val name: String)
