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
class ExtraXPath(private val document: Document) {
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

// --- Flows that cross a function or a class (cross-file analysis) ---
@RestController
class XpathInjectionFlowController(private val xpathInjectionService: XpathInjectionFlowService) {

    // The request value is handed to a private method of the controller.
    @GetMapping("/flow/private")
    fun viaPrivateMethod(@RequestParam input: String) {
        runPrivate(input)
    }

    private fun runPrivate(value: String) {
        // ruleid: kotlin-xpath-injection
        xpath.evaluate("/users/user[@name='" + value + "']/email", doc)
    }

    // The request value is handed to an injected service.
    @GetMapping("/flow/service")
    fun viaService(@RequestParam input: String) {
        xpathInjectionService.apply(input)
    }

    // The request value is handed to a top-level function.
    @GetMapping("/flow/top-level")
    fun viaTopLevel(@RequestParam input: String) {
        xpathInjectionTopLevel(input)
    }

    // Two calls deep, through a suspend function: controller -> service -> object.
    @GetMapping("/flow/two-calls")
    suspend fun viaTwoCalls(@RequestParam input: String) {
        xpathInjectionService.forward(input)
    }

    // A helper that returns its argument keeps the taint.
    @GetMapping("/flow/identity")
    fun viaIdentity(@RequestParam input: String) {
        val same = unchanged(input)
        // ruleid: kotlin-xpath-injection
        xpath.evaluate("/users/user[@name='" + same + "']/email", doc)
    }

    private fun unchanged(s: String): String {
        return s
    }

    // A helper that returns a constant, whatever it was given, drops it.
    @GetMapping("/flow/constant")
    fun viaConstant(@RequestParam input: String) {
        val constant = constantValue(input)
        // ok: kotlin-xpath-injection
        xpath.evaluate("/users/user[@name='" + constant + "']/email", doc)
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
        // ok: kotlin-xpath-injection
        xpath.evaluate("/users/user[@name='" + number.toString() + "']/email", doc)
    }

    // The record the service looked up is stored data, but the flow into the
    // lookup itself is followed.
    @GetMapping("/flow/lookup")
    fun viaLookup(@RequestParam input: String) {
        val record = xpathInjectionService.findRecord(input)
        // ok: kotlin-xpath-injection
        xpath.evaluate("/users/user[@name='" + record.name + "']/email", doc)
    }
}

@Service
class XpathInjectionFlowService {
    fun apply(value: String) {
        // ruleid: kotlin-xpath-injection
        xpath.evaluate("/users/user[@name='" + value + "']/email", doc)
    }

    suspend fun forward(value: String) {
        XpathInjectionFlowHelper.run(value)
    }

    fun findRecord(key: String): FlowRecord {
        // ruleid: kotlin-xpath-injection
        xpath.evaluate("/users/user[@name='" + key + "']/email", doc)
        return FlowRecord("stored")
    }
}

object XpathInjectionFlowHelper {
    fun run(value: String) {
        // ruleid: kotlin-xpath-injection
        xpath.evaluate("/users/user[@name='" + value + "']/email", doc)
    }
}

fun xpathInjectionTopLevel(value: String) {
    // ruleid: kotlin-xpath-injection
    xpath.evaluate("/users/user[@name='" + value + "']/email", doc)
}

class FlowRecord(val name: String)
