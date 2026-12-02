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
