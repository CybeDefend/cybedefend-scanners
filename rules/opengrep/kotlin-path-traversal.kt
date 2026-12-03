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

// Request inputs of Ktor 3 / WebFlux / http4k / Javalin / Micronaut / Quarkus handlers.
class FrameworkSources(private val jdbcTemplate: JdbcTemplate, private val response: HttpServletResponse) {
    fun Route.ktorRoutes() {
        get("/a/{id}") {
            val v = call.pathParameters["id"]
            // ruleid: kotlin-path-traversal
            File("/var/app/files/$v").readBytes()
        }
        get("/b") {
            val v = call.request.header("X-Name")
            // ruleid: kotlin-path-traversal
            File("/var/app/files/$v").readBytes()
        }
        get("/c") {
            val v = call.request.header("X-Count")?.toIntOrNull()
            // ok: kotlin-path-traversal
            File("/var/app/files/$v").readBytes()
        }
    }

    suspend fun webfluxQuery(request: ServerRequest): ServerResponse {
        val v = request.queryParamOrNull("q")
        // ruleid: kotlin-path-traversal
        File("/var/app/files/$v").readBytes()
        return ServerResponse.ok().buildAndAwait()
    }

    fun webfluxPath(request: ServerRequest) {
        val v = request.pathVariable("id")
        // ruleid: kotlin-path-traversal
        File("/var/app/files/$v").readBytes()
    }

    fun http4kHandler(): HttpHandler = { req: Request ->
        val v = req.query("q")
        // ruleid: kotlin-path-traversal
        File("/var/app/files/$v").readBytes()
        Response(OK)
    }

    fun javalin(app: Javalin) {
        app.get("/x") { ctx ->
            val v = ctx.queryParam("q")
            // ruleid: kotlin-path-traversal
            File("/var/app/files/$v").readBytes()
        }
    }

    @Get("/hello/{v}")
    fun micronaut(v: String): String {
        // ruleid: kotlin-path-traversal
        File("/var/app/files/$v").readBytes()
        return "ok"
    }

    @GET
    fun quarkus(@RestQuery v: String) {
        // ruleid: kotlin-path-traversal
        File("/var/app/files/$v").readBytes()
    }

    @Get("/n/{v}")
    fun micronautNumber(v: Int) {
        // ok: kotlin-path-traversal
        File("/var/app/files/$v").readBytes()
    }

    fun notARequest(client: SearchClient) {
        val v = client.query("q")
        // ok: kotlin-path-traversal
        File("/var/app/files/$v").readBytes()
    }
}


// --- Vert.x, JAX-RS (UriInfo), Micronaut (HttpRequest) and expression-body handlers ---

fun vertxParam(ctx: io.vertx.ext.web.RoutingContext) {
    val v = ctx.request().getParam("v")
    // ruleid: kotlin-path-traversal
    File("/var/app/files/$v").readBytes()
}

fun vertxBody(ctx: io.vertx.ext.web.RoutingContext) {
    val b = ctx.body().asString()
    // ruleid: kotlin-path-traversal
    File("/var/app/files/$b").readBytes()
}

fun vertxHeader(rc: io.vertx.ext.web.RoutingContext) {
    val h = rc.request().getHeader("X-Value")
    // ruleid: kotlin-path-traversal
    File("/var/app/files/$h").readBytes()
}

fun vertxNumber(ctx: io.vertx.ext.web.RoutingContext) {
    val n = ctx.request().getParam("n").toInt()
    // ok: kotlin-path-traversal
    File("/var/app/files/$n").readBytes()
}

@GET
fun jaxrsUriInfo(@Context uriInfo: jakarta.ws.rs.core.UriInfo) {
    val q = uriInfo.queryParameters.getFirst("q")
    // ruleid: kotlin-path-traversal
    File("/var/app/files/$q").readBytes()
}

@Get("/mn")
fun micronautRequest(request: io.micronaut.http.HttpRequest<*>) {
    val p = request.parameters.get("p")
    // ruleid: kotlin-path-traversal
    File("/var/app/files/$p").readBytes()
}

@GET
fun jaxrsExpressionBody(@QueryParam("e") e: String) =
    // ruleid: kotlin-path-traversal
    File("/var/app/files/$e").readBytes()

@Get("/mn/{id}")
fun micronautExpressionBody(id: String) =
    // ruleid: kotlin-path-traversal
    File("/var/app/files/$id").readBytes()

fun notAHandler(request: OutgoingCall) {
    val v = request.label
    // ok: kotlin-path-traversal
    File("/var/app/files/$v").readBytes()
}

class OutgoingCall(val label: String)

// --- Adversarial cases ---

@RestController
class Round5Files(private val storage: Path) {

    @GetMapping("/r5/fq")
    fun fullyQualified(@RequestParam name: String): ByteArray {
        // ruleid: kotlin-path-traversal
        return java.io.File("/var/app/files/" + name).readBytes()
    }

    @GetMapping("/r5/parent")
    fun taintedParent(@RequestParam dir: String): String {
        // ruleid: kotlin-path-traversal
        return File(dir, "report.txt").readText()
    }

    @GetMapping("/r5/kpath")
    fun kotlinPathFunction(@RequestParam name: String): String {
        // ruleid: kotlin-path-traversal
        return kotlin.io.path.Path("/var/app/files", name).toFile().readText()
    }

    @GetMapping("/r5/kpath2")
    fun kotlinPathFunctionImported(@RequestParam name: String): String {
        // ruleid: kotlin-path-traversal
        return Path("/var/app/files/$name").readText()
    }

    @GetMapping("/r5/sibling")
    fun sibling(@RequestParam name: String): String {
        // ruleid: kotlin-path-traversal
        return storage.resolveSibling(name).toFile().readText()
    }

    @GetMapping("/r5/raf")
    fun randomAccess(@RequestParam name: String) {
        // ruleid: kotlin-path-traversal
        RandomAccessFile("/var/app/files/$name", "r").use { it.length() }
    }

    @GetMapping("/r5/elvis")
    fun elvisDefault(@RequestParam(required = false) name: String?): String {
        val n = name ?: "default.txt"
        // ruleid: kotlin-path-traversal
        return File("/var/app/files", n).readText()
    }

    @GetMapping("/r5/let")
    fun scopeFunction(@RequestParam name: String): String {
        // ruleid: kotlin-path-traversal
        return name.let { File("/var/app/files", it).readText() }
    }

    @GetMapping("/r5/format")
    fun formatted(@RequestParam name: String): String {
        val p = "/var/app/files/%s.txt".format(name)
        // ruleid: kotlin-path-traversal
        return File(p).readText()
    }

    @GetMapping("/r5/builder")
    fun builder(@RequestParam name: String): String {
        val p = buildString {
            append("/var/app/files/")
            append(name)
        }
        // todoruleid: kotlin-path-traversal
        return File(p).readText()
    }

    @PostMapping("/r5/upload")
    fun upload(@RequestParam("file") file: MultipartFile) {
        // ruleid: kotlin-path-traversal
        val target = File("/var/app/uploads", file.originalFilename!!)
        file.transferTo(target)
    }

    @PostMapping("/r5/upload-ok")
    fun uploadNameOnly(@RequestParam("file") file: MultipartFile) {
        val name = File(file.originalFilename!!).name
        // ok: kotlin-path-traversal
        val target = File("/var/app/uploads", name)
        file.transferTo(target)
    }

    @GetMapping("/r5/dots")
    fun rejectsDotDot(@RequestParam name: String): String {
        if (name.contains("..")) throw IllegalArgumentException("bad name")
        // ok: kotlin-path-traversal
        return File("/var/app/files", name).readText()
    }

    @GetMapping("/r5/dots-in")
    fun rejectsDotDotOperator(@RequestParam name: String): String {
        require(".." !in name) { "bad name" }
        // ok: kotlin-path-traversal
        return File("/var/app/files", name).readText()
    }

    @GetMapping("/r5/canonical")
    fun canonicalContainment(@RequestParam name: String): String {
        val baseDir = File("/var/app/files")
        // ok: kotlin-path-traversal
        val target = File(baseDir, name).canonicalFile
        if (!target.toPath().startsWith(baseDir.canonicalFile.toPath())) throw SecurityException("outside")
        return target.readText()
    }

    @GetMapping("/r5/allow")
    fun allowlist(@RequestParam name: String): String {
        val file = when (name) {
            "terms" -> "terms.html"
            "privacy" -> "privacy.html"
            else -> throw IllegalArgumentException("unknown")
        }
        // ok: kotlin-path-traversal
        return File("/var/app/pages", file).readText()
    }

    @GetMapping("/r5/regex")
    fun fullMatch(@RequestParam name: String): String {
        if (!Regex("[A-Za-z0-9_-]+").matches(name)) throw IllegalArgumentException("bad name")
        // ok: kotlin-path-traversal
        return File("/var/app/files", "$name.json").readText()
    }

    @GetMapping("/r5/uuid")
    fun uuidOnly(@RequestParam id: String): String {
        val key = UUID.fromString(id)
        // ok: kotlin-path-traversal
        return File("/var/app/files", "$key.json").readText()
    }

    @GetMapping("/r5/nio-name")
    fun nioFileName(@RequestParam name: String): String {
        val leaf = Paths.get(name).fileName.toString()
        // ok: kotlin-path-traversal
        return storage.resolve(leaf).toFile().readText()
    }

    @GetMapping("/r5/config")
    fun fromConfiguration(@Value("\${app.dir}") dir: String): String {
        // ok: kotlin-path-traversal
        return File(dir, "app.log").readText()
    }

    @GetMapping("/r5/lookalike")
    fun unrelatedResolve(@RequestParam name: String, resolver: BeanNameResolver): Any {
        // ok: kotlin-path-traversal
        return resolver.lookup(name)
    }
}

fun Route.round5Upload(uploadDir: File) {
    post("/r5/ktor-upload") {
        val multipart = call.receiveMultipart()
        multipart.forEachPart { part ->
            if (part is PartData.FileItem) {
                val fileName = part.originalFileName as String
                // ruleid: kotlin-path-traversal
                File(uploadDir, fileName).writeBytes(part.provider().readRemaining().readByteArray())
            }
            part.dispose()
        }
    }
    post("/r5/ktor-upload-ok") {
        call.receiveMultipart().forEachPart { part ->
            if (part is PartData.FileItem) {
                val leaf = File(part.originalFileName ?: "upload.bin").name
                // ok: kotlin-path-traversal
                File(uploadDir, leaf).writeBytes(part.provider().readRemaining().readByteArray())
            }
        }
    }
}

fun Route.round5UploadExtension(uploadDir: File) {
    post("/r5/ktor-upload-ext") {
        call.receiveMultipart().forEachPart { part ->
            if (part is PartData.FileItem) {
                // ok: kotlin-path-traversal
                val ext = File(part.originalFileName).extension
                // ok: kotlin-path-traversal
                val target = File(uploadDir, "upload-${System.currentTimeMillis()}.$ext")
                target.writeBytes(part.provider().readRemaining().readByteArray())
            }
        }
    }
}

@RestController
class Round5Extension {
    @PostMapping("/r5/ext")
    fun textAfterLastDot(@RequestParam name: String, @RequestBody body: ByteArray) {
        // "a./../../x" keeps a path after the last dot: this is not an extension check.
        val ext = name.substringAfterLast('.')
        // ruleid: kotlin-path-traversal
        File("/var/app/uploads/upload.$ext").writeBytes(body)
    }
}

class Round5UploadService(private val uploadDir: File) {
    fun store(file: MultipartFile) {
        // ruleid: kotlin-path-traversal
        file.transferTo(File(uploadDir, file.originalFilename!!))
    }

    fun storeMicronaut(upload: CompletedFileUpload) {
        // ruleid: kotlin-path-traversal
        File(uploadDir, upload.filename).writeBytes(upload.bytes)
    }

    fun storeGeneratedName(file: MultipartFile) {
        // ok: kotlin-path-traversal
        file.transferTo(File(uploadDir, UUID.randomUUID().toString() + ".bin"))
    }

    fun storeLeaf(file: MultipartFile) {
        val leaf = File(file.originalFilename ?: "upload").name
        // ok: kotlin-path-traversal
        file.transferTo(File(uploadDir, leaf))
    }
}
