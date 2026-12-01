// Annotated test file for kotlin-ssrf. Deliberately vulnerable: do not run.
package com.example.ssrf

import io.ktor.client.*
import io.ktor.client.request.*
import io.ktor.server.application.*
import io.ktor.server.routing.*
import java.net.URL
import java.net.URLEncoder
import org.springframework.web.bind.annotation.*
import org.springframework.web.client.RestTemplate
import org.springframework.web.reactive.function.client.WebClient

@RestController
class FetchController(private val restTemplate: RestTemplate, private val webClient: WebClient) {
    @GetMapping("/fetch")
    fun fetch(@RequestParam url: String): String {
        // ruleid: kotlin-ssrf
        return URL(url).readText()
    }

    @GetMapping("/proxy")
    fun proxy(@RequestParam target: String): String? {
        // ruleid: kotlin-ssrf
        return restTemplate.getForObject(target, String::class.java)
    }

    @GetMapping("/status")
    fun status(@RequestParam host: String): Any {
        // ruleid: kotlin-ssrf
        return webClient.get().uri("http://$host/status").retrieve()
    }

    @GetMapping("/conn")
    fun conn(@RequestParam("cb") cb: String): Int {
        val u = URL(cb)
        // ruleid: kotlin-ssrf
        val c = u.openConnection() as java.net.HttpURLConnection
        return c.responseCode
    }

    // --- negatives ---

    @GetMapping("/ok1")
    fun fixedHost(@RequestParam id: String): String? {
        // ok: kotlin-ssrf
        return restTemplate.getForObject("https://api.example.com/users/$id", String::class.java)
    }

    @GetMapping("/ok2")
    fun template(@RequestParam id: String): String? {
        // ok: kotlin-ssrf
        return restTemplate.getForObject("https://api.example.com/users/{id}", String::class.java, id)
    }

    fun internal(configured: String): String {
        // ok: kotlin-ssrf
        return URL(configured).readText()
    }
}

fun Application.proxyRoutes(client: HttpClient) {
    routing {
        get("/k") {
            val target = call.request.queryParameters["url"]!!
            // ruleid: kotlin-ssrf
            client.get(target)
        }
        get("/k-ok") {
            val q = call.request.queryParameters["q"]!!
            // ok: kotlin-ssrf
            client.get("https://search.example.com/api?q=" + URLEncoder.encode(q, "UTF-8"))
        }
        get("/k-map") {
            val key = call.parameters["key"]
            val cache = mapOf("a" to "b")
            // ok: kotlin-ssrf
            cache.get(key)
        }
    }
}
