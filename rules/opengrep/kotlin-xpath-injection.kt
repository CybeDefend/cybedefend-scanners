// Annotated test file for kotlin-xpath-injection. Deliberately vulnerable: do not run.
package com.example.xpath

import io.ktor.server.application.*
import io.ktor.server.request.*
import io.ktor.server.routing.*
import jakarta.servlet.http.HttpServletRequest
import javax.xml.namespace.QName
import javax.xml.xpath.XPath
import javax.xml.xpath.XPathConstants
import javax.xml.xpath.XPathFactory
import org.dom4j.Document
import org.dom4j.DocumentHelper
import org.springframework.web.bind.annotation.*
import org.w3c.dom.NodeList

@RestController
class UserStoreController(private val doc: org.w3c.dom.Document, private val dom4j: Document) {
    private val xpath: XPath = XPathFactory.newInstance().newXPath()

    @GetMapping("/user")
    fun user(@RequestParam name: String): String {
        // ruleid: kotlin-xpath-injection
        return xpath.evaluate("/users/user[@name='$name']/email", doc)
    }

    @PostMapping("/login")
    fun login(@RequestParam user: String, @RequestParam pass: String): Boolean {
        val expr = "/users/user[name='" + user + "' and password='" + pass + "']"
        // ruleid: kotlin-xpath-injection
        val nodes = xpath.compile(expr).evaluate(doc, XPathConstants.NODESET) as NodeList
        return nodes.length > 0
    }

    @GetMapping("/inline")
    fun inline(@RequestHeader("X-Role") role: String): Any? {
        // ruleid: kotlin-xpath-injection
        return XPathFactory.newInstance().newXPath().evaluate("//role[@id='$role']", doc, XPathConstants.NODE)
    }

    @GetMapping("/dom4j")
    fun dom4jNodes(@RequestParam tag: String): Any {
        // ruleid: kotlin-xpath-injection
        val list = dom4j.selectNodes("//item[@tag='$tag']")
        // ruleid: kotlin-xpath-injection
        val single = dom4j.selectSingleNode("//item[@tag='" + tag + "']")
        // ruleid: kotlin-xpath-injection
        val x = DocumentHelper.createXPath("//item[@tag='$tag']")
        return listOf(list, single, x)
    }

    // --- negatives ---

    @GetMapping("/user/ok")
    fun userWithVariable(@RequestParam name: String): String {
        val xp = XPathFactory.newInstance().newXPath()
        xp.setXPathVariableResolver { q: QName -> if (q.localPart == "name") name else null }
        // ok: kotlin-xpath-injection
        return xp.evaluate("/users/user[@name=\$name]/email", doc)
    }

    @GetMapping("/user/id")
    fun userById(@RequestParam id: Long): String {
        // ok: kotlin-xpath-injection
        return xpath.evaluate("/users/user[@id=$id]/email", doc)
    }

    @GetMapping("/user/parsed")
    fun userParsed(@RequestParam id: String): String {
        val n = id.toInt()
        // ok: kotlin-xpath-injection
        return xpath.evaluate("/users/user[$n]/email", doc)
    }

    fun internal(path: String): String {
        // ok: kotlin-xpath-injection
        return xpath.evaluate(path, doc)
    }

    @GetMapping("/regex")
    fun regex(@RequestParam pattern: String): Boolean {
        // ok: kotlin-xpath-injection
        return Regex(pattern).containsMatchIn("abc")
    }

    @GetMapping("/script")
    fun script(@RequestParam src: String, compiler: SomeCompiler): Any {
        // ok: kotlin-xpath-injection
        return compiler.compile(src)
    }
}

fun servlet(request: HttpServletRequest, doc: org.w3c.dom.Document) {
    val xp = XPathFactory.newInstance().newXPath()
    val q = request.getParameter("q")
    // ruleid: kotlin-xpath-injection
    xp.evaluate("//book[title='$q']", doc)
}

fun Application.xpathRoutes(doc: org.w3c.dom.Document, xPath: XPath) {
    routing {
        get("/ktor/book") {
            val title = call.request.queryParameters["title"]
            // ruleid: kotlin-xpath-injection
            xPath.evaluate("//book[title='$title']", doc)
        }
    }
}

interface SomeCompiler { fun compile(s: String): Any }

// --- Adversarial cases ---
@RestController
class Round5XPath(private val document: Document) {
    @GetMapping("/r5/format")
    fun formatted(@RequestParam user: String): String {
        val xpath = XPathFactory.newInstance().newXPath()
        val expression = String.format("/users/user[@name='%s']/role", user)
        // ruleid: kotlin-xpath-injection
        return xpath.evaluate(expression, document)
    }

    @GetMapping("/r5/ok-variable")
    fun variableResolver(@RequestParam user: String): String {
        val xpath = XPathFactory.newInstance().newXPath()
        xpath.setXPathVariableResolver { name -> if (name.localPart == "user") user else null }
        // ok: kotlin-xpath-injection
        return xpath.evaluate("/users/user[@name=\$user]/role", document)
    }

    @GetMapping("/r5/ok-number")
    fun numericIndex(@RequestParam index: Int): String {
        val xpath = XPathFactory.newInstance().newXPath()
        // ok: kotlin-xpath-injection
        return xpath.evaluate("/users/user[$index]/name", document)
    }

    @GetMapping("/r5/ok-regex")
    fun validatedName(@RequestParam user: String): String {
        require(NAME.matches(user)) { "bad name" }
        val xpath = XPathFactory.newInstance().newXPath()
        // ok: kotlin-xpath-injection
        return xpath.evaluate("/users/user[@name='$user']/role", document)
    }

    companion object {
        val NAME = Regex("[A-Za-z0-9]+")
    }
}
