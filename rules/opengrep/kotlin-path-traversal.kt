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
class ExtraFiles(private val storage: Path) {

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
        // ruleid: kotlin-path-traversal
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

fun Route.extraUpload(uploadDir: File) {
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

fun Route.extraUploadExtension(uploadDir: File) {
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
class ExtraExtension {
    @PostMapping("/r5/ext")
    fun textAfterLastDot(@RequestParam name: String, @RequestBody body: ByteArray) {
        // "a./../../x" keeps a path after the last dot: this is not an extension check.
        val ext = name.substringAfterLast('.')
        // ruleid: kotlin-path-traversal
        File("/var/app/uploads/upload.$ext").writeBytes(body)
    }
}

class ExtraUploadService(private val uploadDir: File) {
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

// --- Flows that cross a function or a class (cross-file analysis) ---
@RestController
class PathTraversalFlowController(private val pathTraversalService: PathTraversalFlowService) {

    // The request value is handed to a private method of the controller.
    @GetMapping("/flow/private")
    fun viaPrivateMethod(@RequestParam input: String) {
        runPrivate(input)
    }

    private fun runPrivate(value: String) {
        // ruleid: kotlin-path-traversal
        File("/var/app/files/" + value).readBytes()
    }

    // The request value is handed to an injected service.
    @GetMapping("/flow/service")
    fun viaService(@RequestParam input: String) {
        pathTraversalService.apply(input)
    }

    // The request value is handed to a top-level function.
    @GetMapping("/flow/top-level")
    fun viaTopLevel(@RequestParam input: String) {
        pathTraversalTopLevel(input)
    }

    // Two calls deep, through a suspend function: controller -> service -> object.
    @GetMapping("/flow/two-calls")
    suspend fun viaTwoCalls(@RequestParam input: String) {
        pathTraversalService.forward(input)
    }

    // A helper that returns its argument keeps the taint.
    @GetMapping("/flow/identity")
    fun viaIdentity(@RequestParam input: String) {
        val same = unchanged(input)
        // ruleid: kotlin-path-traversal
        File("/var/app/files/" + same).readBytes()
    }

    private fun unchanged(s: String): String {
        return s
    }

    // A helper that returns a constant, whatever it was given, drops it.
    @GetMapping("/flow/constant")
    fun viaConstant(@RequestParam input: String) {
        val constant = constantValue(input)
        // ok: kotlin-path-traversal
        File("/var/app/files/" + constant).readBytes()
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
        // ok: kotlin-path-traversal
        File("/var/app/files/" + number.toString()).readBytes()
    }

    // The record the service looked up is stored data, but the flow into the
    // lookup itself is followed.
    @GetMapping("/flow/lookup")
    fun viaLookup(@RequestParam input: String) {
        val record = pathTraversalService.findRecord(input)
        // ok: kotlin-path-traversal
        File("/var/app/files/" + record.name).readBytes()
    }
}

@Service
class PathTraversalFlowService {
    fun apply(value: String) {
        // ruleid: kotlin-path-traversal
        File("/var/app/files/" + value).readBytes()
    }

    suspend fun forward(value: String) {
        PathTraversalFlowHelper.run(value)
    }

    fun findRecord(key: String): FlowRecord {
        // ruleid: kotlin-path-traversal
        File("/var/app/files/" + key).readBytes()
        return FlowRecord("stored")
    }
}

object PathTraversalFlowHelper {
    fun run(value: String) {
        // ruleid: kotlin-path-traversal
        File("/var/app/files/" + value).readBytes()
    }
}

fun pathTraversalTopLevel(value: String) {
    // ruleid: kotlin-path-traversal
    File("/var/app/files/" + value).readBytes()
}

class FlowRecord(val name: String)

// --- The storage resolves the key and only returns a file under its root ---
@RestController
class BucketController(private val storage: DiskStore, private val rawStorage: RawDiskStore) {

    @DeleteMapping("/buckets/{bucket}/{key}")
    fun deleteKey(@PathVariable bucket: String, @PathVariable key: String) {
        storage.remove(key)
        rawStorage.remove(key)
    }
}

class DiskStore(private val dir: File) {
    private val dirRoot = dir.canonicalFile
    private val dirRootPrefix = dirRoot.path + File.separator

    private fun resolveKey(key: String): File? {
        // ok: kotlin-path-traversal
        val resolved = runCatching { File(dir, key).canonicalFile }.getOrNull() ?: return null
        return resolved.takeIf { it == dirRoot || it.path.startsWith(dirRootPrefix) }
    }

    fun remove(key: String) = resolveKey(key)?.delete() == true
}

class RawDiskStore(private val dir: File) {
    private fun resolveKey(key: String): File? {
        // ruleid: kotlin-path-traversal
        val resolved = runCatching { File(dir, key).canonicalFile }.getOrNull() ?: return null
        return resolved.takeIf { it.exists() }
    }

    fun remove(key: String) = resolveKey(key)?.delete() == true
}

// --- A path built by a one-line function of the same class, called through this ---
@RestController
class OneLineHelperController {
    private val root = "/var/app/files/"

    private fun under(name: String) = root + name

    private fun underName(name: String): String = root + name.substringAfterLast('/').toIntOrNull()

    @GetMapping("/one-line/plain")
    fun plain(@RequestParam name: String): String {
        val p = under(name)
        // ruleid: kotlin-path-traversal
        return File(p).readText()
    }

    @GetMapping("/one-line/this")
    fun viaThis(@RequestParam name: String): String {
        val p = this.under(name)
        // ruleid: kotlin-path-traversal
        return File(p).readText()
    }

    @GetMapping("/one-line/this-ok")
    fun viaThisNumber(@RequestParam name: String): String {
        val p = this.underName(name)
        // ok: kotlin-path-traversal
        return File(p).readText()
    }
}

// --- A path only turned into a URL, to be stored ---
@RestController
class LibraryRootController {
    @PostMapping("/libraries")
    fun add(@RequestBody root: String): String {
        // ok: kotlin-path-traversal
        val url = Paths.get(root).toUri().toURL()
        // ruleid: kotlin-path-traversal
        val text = Paths.get(root).toFile().readText()
        return url.toString() + text
    }
}
