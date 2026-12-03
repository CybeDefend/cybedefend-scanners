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
class Round5Xslt {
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
