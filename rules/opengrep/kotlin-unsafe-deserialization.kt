// Annotated test file for kotlin-unsafe-deserialization. Deliberately vulnerable: do not run.
package com.example.deser

import io.ktor.server.application.*
import io.ktor.server.request.*
import io.ktor.server.routing.*
import java.io.ByteArrayInputStream
import java.io.InputStream
import java.io.ObjectInputStream
import javax.servlet.http.HttpServletRequest
import org.springframework.web.bind.annotation.*
import org.yaml.snakeyaml.Yaml

@RestController
class ImportController {
    @PostMapping("/import")
    fun import(@RequestBody data: ByteArray): Any {
        // ruleid: kotlin-unsafe-deserialization
        return ObjectInputStream(ByteArrayInputStream(data)).readObject()
    }

    fun servlet(request: HttpServletRequest): Any {
        // ruleid: kotlin-unsafe-deserialization
        return ObjectInputStream(request.inputStream).readObject()
    }

    @PostMapping("/yaml")
    fun yaml(@RequestBody doc: String): Any {
        val yaml = Yaml()
        // ruleid: kotlin-unsafe-deserialization
        return yaml.load(doc)
    }

    // --- negatives ---

    fun cache(file: InputStream): Any {
        // ok: kotlin-unsafe-deserialization
        return ObjectInputStream(file).readObject()
    }

    @PostMapping("/json")
    fun json(@RequestBody doc: String, mapper: com.fasterxml.jackson.databind.ObjectMapper): Any {
        // ok: kotlin-unsafe-deserialization
        return mapper.readValue(doc, Dto::class.java)
    }

    @PostMapping("/yaml-safe")
    fun yamlSafe(@RequestBody doc: String): Any {
        val yaml = Yaml(SafeConstructor(LoaderOptions()))
        // ok: kotlin-unsafe-deserialization
        return yaml.load(doc)
    }

}

fun Application.deserRoutes() {
    routing {
        post("/k") {
            val stream = call.receiveStream()
            // ruleid: kotlin-unsafe-deserialization
            val obj = ObjectInputStream(stream).readObject()
        }
    }
}
