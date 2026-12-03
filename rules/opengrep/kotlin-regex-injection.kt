// Annotated test file for kotlin-regex-injection. Deliberately vulnerable: do not run.
package com.example.regex

import io.ktor.server.application.*
import io.ktor.server.request.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import java.util.regex.Pattern
import javax.servlet.http.HttpServletRequest
import org.springframework.web.bind.annotation.*

@RestController
class SearchController(private val names: List<String>) {

    @GetMapping("/search")
    fun search(@RequestParam q: String): List<String> {
        // ruleid: kotlin-regex-injection
        val re = Regex(q, RegexOption.IGNORE_CASE)
        return names.filter { re.containsMatchIn(it) }
    }

    @GetMapping("/prefix/{prefix}")
    fun prefix(@PathVariable prefix: String): List<String> {
        // ruleid: kotlin-regex-injection
        val re = "^$prefix.*".toRegex()
        return names.filter { re.matches(it) }
    }

    @GetMapping("/mask")
    fun mask(@RequestHeader("X-Mask") mask: String, @RequestParam text: String): String {
        // ruleid: kotlin-regex-injection
        return text.replace(mask.toRegex(), "***")
    }

    @GetMapping("/java")
    fun javaPattern(@RequestParam expr: String, @RequestParam text: String): Boolean {
        // ruleid: kotlin-regex-injection
        return Pattern.compile("($expr)+$").matcher(text).find()
    }

    fun servlet(request: HttpServletRequest): Boolean {
        val filter = request.getParameter("filter")
        // ruleid: kotlin-regex-injection
        return filter.toPattern().matcher("abc").matches()
    }

    // --- negatives ---

    @GetMapping("/escaped")
    fun escaped(@RequestParam q: String): List<String> {
        // ok: kotlin-regex-injection
        val re = Regex(Regex.escape(q), RegexOption.IGNORE_CASE)
        return names.filter { re.containsMatchIn(it) }
    }

    @GetMapping("/literal")
    fun literal(@RequestParam q: String): List<String> {
        // ok: kotlin-regex-injection
        val re = Regex(q, RegexOption.LITERAL)
        return names.filter { re.containsMatchIn(it) }
    }

    @GetMapping("/literal-set")
    fun literalSet(@RequestParam q: String): List<String> {
        // ok: kotlin-regex-injection
        val re = q.toRegex(setOf(RegexOption.LITERAL, RegexOption.IGNORE_CASE))
        return names.filter { re.containsMatchIn(it) }
    }

    @GetMapping("/from-literal")
    fun fromLiteral(@RequestParam q: String): List<String> {
        // ok: kotlin-regex-injection
        val re = Regex.fromLiteral(q)
        return names.filter { re.containsMatchIn(it) }
    }

    @GetMapping("/quoted")
    fun quoted(@RequestParam q: String, @RequestParam text: String): Boolean {
        // ok: kotlin-regex-injection
        return Pattern.compile(".*" + Pattern.quote(q) + ".*").matcher(text).matches()
    }

    @GetMapping("/subject")
    fun subject(@RequestParam text: String): Boolean {
        // ok: kotlin-regex-injection
        return Regex("^[a-z]{1,32}$").matches(text)
    }

    @GetMapping("/plain")
    fun plain(@RequestParam q: String, @RequestParam text: String): Boolean {
        // Kotlin's String.replace(String, String) and split(String) are literal.
        // ok: kotlin-regex-injection
        return text.replace(q, "").isEmpty() || text.split(q).size > 1
    }

    @GetMapping("/count")
    fun count(@RequestParam n: Int, @RequestParam text: String): Boolean {
        // ok: kotlin-regex-injection
        return Regex("\\d{$n}").matches(text)
    }

    fun internal(configured: String, text: String): Boolean {
        // ok: kotlin-regex-injection
        return configured.toRegex().containsMatchIn(text)
    }
}

fun Application.routes() {
    routing {
        get("/filter") {
            val pattern = call.request.queryParameters["pattern"] ?: ""
            // ruleid: kotlin-regex-injection
            val matches = Regex(pattern).findAll(call.receiveText()).count()
            call.respondText(matches.toString())
        }
        get("/filter-safe") {
            val pattern = call.request.queryParameters["pattern"] ?: ""
            // ok: kotlin-regex-injection
            val matches = Regex(Regex.escape(pattern)).findAll("abc").count()
            call.respondText(matches.toString())
        }
    }
}

// --- Adversarial cases ---
@RestController
class Round5Search(private val items: List<String>) {
    @GetMapping("/r5/contains")
    fun containsMatchIn(@RequestParam q: String): List<String> {
        // ruleid: kotlin-regex-injection
        val re = Regex(".*$q.*", RegexOption.IGNORE_CASE)
        return items.filter { re.matches(it) }
    }

    @GetMapping("/r5/replace")
    fun replaceWithUserPattern(@RequestParam pattern: String, @RequestParam text: String): String {
        // ruleid: kotlin-regex-injection
        return text.replace(pattern.toRegex(), "")
    }

    @GetMapping("/r5/ok-escape")
    fun escaped(@RequestParam q: String): List<String> {
        // ok: kotlin-regex-injection
        val re = Regex(Regex.escape(q), RegexOption.IGNORE_CASE)
        return items.filter { re.containsMatchIn(it) }
    }

    @GetMapping("/r5/ok-quote")
    fun quoted(@RequestParam q: String): List<String> {
        // ok: kotlin-regex-injection
        val p = Pattern.compile(Pattern.quote(q))
        return items.filter { p.matcher(it).find() }
    }

    @GetMapping("/r5/ok-literal")
    fun literalOption(@RequestParam q: String): List<String> {
        // ok: kotlin-regex-injection
        val re = Regex(q, RegexOption.LITERAL)
        return items.filter { re.containsMatchIn(it) }
    }

    @GetMapping("/r5/ok-input")
    fun userTextAgainstConstantPattern(@RequestParam email: String): Boolean {
        // ok: kotlin-regex-injection
        return Regex("[a-z0-9.]+@[a-z0-9.]+").matches(email)
    }

    @GetMapping("/r5/ok-plain")
    fun plainContains(@RequestParam q: String): List<String> {
        // ok: kotlin-regex-injection
        return items.filter { it.contains(q, ignoreCase = true) }
    }
}
