// Annotated test file for kotlin-xslt-injection. Deliberately vulnerable: do not run.
package com.example.xslt

import io.ktor.server.application.*
import io.ktor.server.request.*
import io.ktor.server.routing.*
import java.io.StringReader
import java.io.StringWriter
import java.net.URL
import javax.xml.XMLConstants
import javax.xml.transform.TransformerFactory
import javax.xml.transform.stream.StreamResult
import javax.xml.transform.stream.StreamSource
import org.springframework.web.bind.annotation.*
import org.springframework.web.multipart.MultipartFile

@RestController
class ReportController {
    private val factory: TransformerFactory = TransformerFactory.newInstance()

    @PostMapping("/render")
    fun render(@RequestParam stylesheet: MultipartFile, @RequestParam xml: String): String {
        // ruleid: kotlin-xslt-injection
        val transformer = factory.newTransformer(StreamSource(stylesheet.inputStream))
        val out = StringWriter()
        transformer.transform(StreamSource(StringReader(xml)), StreamResult(out))
        return out.toString()
    }

    @PostMapping("/render2")
    fun render2(@RequestBody xsl: String): Any {
        // ruleid: kotlin-xslt-injection
        return TransformerFactory.newInstance().newTemplates(StreamSource(StringReader(xsl)))
    }

    @GetMapping("/render3")
    fun render3(@RequestParam("xslUrl") xslUrl: String): Any {
        val tf = TransformerFactory.newInstance()
        val source = StreamSource(URL(xslUrl).openStream())
        // ruleid: kotlin-xslt-injection
        return tf.newTransformer(source)
    }

    // --- negatives ---

    @PostMapping("/render/ok")
    fun renderBundled(@RequestParam xml: String): String {
        val xsl = javaClass.getResourceAsStream("/xsl/report.xsl")
        // ok: kotlin-xslt-injection
        val transformer = factory.newTransformer(StreamSource(xsl))
        transformer.setParameter("title", xml)
        val out = StringWriter()
        // ok: kotlin-xslt-injection
        transformer.transform(StreamSource(StringReader(xml)), StreamResult(out))
        return out.toString()
    }

    @GetMapping("/render/choice")
    fun renderChoice(@RequestParam theme: String): Any {
        val path = when (theme) {
            "dark" -> "/xsl/dark.xsl"
            else -> "/xsl/light.xsl"
        }
        // ok: kotlin-xslt-injection
        return factory.newTransformer(StreamSource(javaClass.getResourceAsStream(path)))
    }

    @GetMapping("/identity")
    fun identity(@RequestParam xml: String): String {
        // ok: kotlin-xslt-injection
        val t = TransformerFactory.newInstance().newTransformer()
        val out = StringWriter()
        t.transform(StreamSource(StringReader(xml)), StreamResult(out))
        return out.toString()
    }

    fun internal(xsl: String): Any {
        // ok: kotlin-xslt-injection
        return factory.newTransformer(StreamSource(StringReader(xsl)))
    }

    @GetMapping("/other")
    fun other(@RequestParam name: String, templateCache: TemplateCache): Any {
        // ok: kotlin-xslt-injection
        return templateCache.newTemplates(name)
    }
}

fun Application.xsltRoutes() {
    routing {
        post("/ktor/xslt") {
            val xsl = call.receiveText()
            val transformerFactory = TransformerFactory.newInstance()
            transformerFactory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)
            // ruleid: kotlin-xslt-injection
            val t = transformerFactory.newTransformer(StreamSource(StringReader(xsl)))
        }
    }
}

interface TemplateCache { fun newTemplates(name: String): Any }

// --- Adversarial cases ---
@RestController
class ExtraXslt {
    @PostMapping("/r5/xslt")
    fun userStylesheet(@RequestBody stylesheet: String): Transformer {
        val factory = TransformerFactory.newInstance()
        // ruleid: kotlin-xslt-injection
        return factory.newTransformer(StreamSource(StringReader(stylesheet)))
    }

    @PostMapping("/r5/xslt-ok")
    fun bundledStylesheet(@RequestBody xml: String): Transformer {
        val factory = TransformerFactory.newInstance()
        // ok: kotlin-xslt-injection
        return factory.newTransformer(StreamSource(javaClass.getResourceAsStream("/report.xsl")))
    }
}

// --- Flows that cross a function or a class (cross-file analysis) ---
@RestController
class XsltInjectionFlowController(private val xsltInjectionService: XsltInjectionFlowService) {

    // The request value is handed to a private method of the controller.
    @GetMapping("/flow/private")
    fun viaPrivateMethod(@RequestParam input: String) {
        runPrivate(input)
    }

    private fun runPrivate(value: String) {
        // ruleid: kotlin-xslt-injection
        factory.newTransformer(StreamSource(StringReader(value)))
    }

    // The request value is handed to an injected service.
    @GetMapping("/flow/service")
    fun viaService(@RequestParam input: String) {
        xsltInjectionService.apply(input)
    }

    // The request value is handed to a top-level function.
    @GetMapping("/flow/top-level")
    fun viaTopLevel(@RequestParam input: String) {
        xsltInjectionTopLevel(input)
    }

    // Two calls deep, through a suspend function: controller -> service -> object.
    @GetMapping("/flow/two-calls")
    suspend fun viaTwoCalls(@RequestParam input: String) {
        xsltInjectionService.forward(input)
    }

    // A helper that returns its argument keeps the taint.
    @GetMapping("/flow/identity")
    fun viaIdentity(@RequestParam input: String) {
        val same = unchanged(input)
        // ruleid: kotlin-xslt-injection
        factory.newTransformer(StreamSource(StringReader(same)))
    }

    private fun unchanged(s: String): String {
        return s
    }

    // A helper that returns a constant, whatever it was given, drops it.
    @GetMapping("/flow/constant")
    fun viaConstant(@RequestParam input: String) {
        val constant = constantValue(input)
        // ok: kotlin-xslt-injection
        factory.newTransformer(StreamSource(StringReader(constant)))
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
        // ok: kotlin-xslt-injection
        factory.newTransformer(StreamSource(StringReader(number.toString())))
    }

    // The record the service looked up is stored data, but the flow into the
    // lookup itself is followed.
    @GetMapping("/flow/lookup")
    fun viaLookup(@RequestParam input: String) {
        val record = xsltInjectionService.findRecord(input)
        // ok: kotlin-xslt-injection
        factory.newTransformer(StreamSource(StringReader(record.name)))
    }
}

@Service
class XsltInjectionFlowService {
    fun apply(value: String) {
        // ruleid: kotlin-xslt-injection
        factory.newTransformer(StreamSource(StringReader(value)))
    }

    suspend fun forward(value: String) {
        XsltInjectionFlowHelper.run(value)
    }

    fun findRecord(key: String): FlowRecord {
        // ruleid: kotlin-xslt-injection
        factory.newTransformer(StreamSource(StringReader(key)))
        return FlowRecord("stored")
    }
}

object XsltInjectionFlowHelper {
    fun run(value: String) {
        // ruleid: kotlin-xslt-injection
        factory.newTransformer(StreamSource(StringReader(value)))
    }
}

fun xsltInjectionTopLevel(value: String) {
    // ruleid: kotlin-xslt-injection
    factory.newTransformer(StreamSource(StringReader(value)))
}

class FlowRecord(val name: String)
