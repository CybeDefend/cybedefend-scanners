// Annotated test file for kotlin-path-traversal. Deliberately vulnerable: do not run.
package com.example.files

import io.ktor.server.application.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import java.io.File
import java.nio.file.Path
import java.nio.file.Paths
import org.springframework.web.bind.annotation.*

@RestController
class FileController {
    private val base: Path = Paths.get("/var/app/files")

    @GetMapping("/download")
    fun download(@RequestParam name: String): ByteArray {
        // ruleid: kotlin-path-traversal
        return File("/var/app/files/$name").readBytes()
    }

    @GetMapping("/read")
    fun read(@RequestParam path: String): String {
        // ruleid: kotlin-path-traversal
        return base.resolve(path).toFile().readText()
    }

    @GetMapping("/child")
    fun child(@RequestParam("f") f: String) =
        // ruleid: kotlin-path-traversal
        File(File("/data"), f).readText()

    // --- negatives ---

    @GetMapping("/ok1")
    fun nameOnly(@RequestParam name: String): ByteArray {
        val safe = File(name).name
        // ok: kotlin-path-traversal
        return File("/var/app/files", safe).readBytes()
    }

    @GetMapping("/ok2")
    fun checked(@RequestParam name: String): ByteArray {
        // ok: kotlin-path-traversal
        val p = base.resolve(name).normalize()
        if (!p.startsWith(base)) throw SecurityException("outside base")
        return p.toFile().readBytes()
    }

    fun internal(dir: String): File {
        // ok: kotlin-path-traversal
        return File(dir, "app.log")
    }
}

fun Application.fileRoutes() {
    routing {
        get("/static/{file}") {
            val file = call.parameters["file"]!!
            // ruleid: kotlin-path-traversal
            call.respondFile(File("uploads"), file)
        }
    }
}
