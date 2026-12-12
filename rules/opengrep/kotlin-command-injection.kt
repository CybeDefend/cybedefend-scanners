// Annotated test file for kotlin-command-injection. Deliberately vulnerable: do not run.
package com.example.cmd

import io.ktor.server.application.*
import io.ktor.server.routing.*
import org.springframework.web.bind.annotation.*

@RestController
class ToolsController {
    @GetMapping("/ping")
    fun ping(@RequestParam host: String) {
        // ruleid: kotlin-command-injection
        Runtime.getRuntime().exec("ping -c 1 $host")
    }

    @GetMapping("/sh")
    fun shell(@RequestParam file: String) {
        // ruleid: kotlin-command-injection
        ProcessBuilder("/bin/sh", "-c", "cat " + file).start()
    }

    @GetMapping("/bash")
    fun bash(@RequestParam dir: String) {
        // ruleid: kotlin-command-injection
        ProcessBuilder(listOf("bash", "-c", "ls $dir")).start()
    }

    @GetMapping("/tool")
    fun tool(@RequestParam tool: String) {
        // ruleid: kotlin-command-injection
        ProcessBuilder(tool, "--version").start()
    }

    // --- negatives ---

    @GetMapping("/ok1")
    fun args(@RequestParam host: String) {
        // ok: kotlin-command-injection
        ProcessBuilder("ping", "-c", "1", host).start()
    }

    @GetMapping("/ok2")
    fun array(@RequestParam host: String) {
        // ok: kotlin-command-injection
        Runtime.getRuntime().exec(arrayOf("ping", "-c", "1", host))
    }

    @GetMapping("/ok3")
    fun count(@RequestParam n: String) {
        val count = n.toInt()
        // ok: kotlin-command-injection
        Runtime.getRuntime().exec("ping -c $count localhost")
    }

    fun internal(binary: String) {
        // ok: kotlin-command-injection
        Runtime.getRuntime().exec("$binary --check")
    }

    @GetMapping("/ok4")
    fun other(@RequestParam job: String, executor: JobRunner) {
        // ok: kotlin-command-injection
        executor.exec(job)
    }
}

fun Application.cmdRoutes() {
    routing {
        get("/convert") {
            val name = call.parameters["name"]
            // ruleid: kotlin-command-injection
            Runtime.getRuntime().exec("convert $name out.png")
        }
    }
}

// Request inputs of Ktor 3 / WebFlux / http4k / Javalin / Micronaut / Quarkus handlers.
class FrameworkSources(private val jdbcTemplate: JdbcTemplate, private val response: HttpServletResponse) {
    fun Route.ktorRoutes() {
        get("/a/{id}") {
            val v = call.pathParameters["id"]
            // ruleid: kotlin-command-injection
            Runtime.getRuntime().exec("ping -c 1 $v")
        }
        get("/b") {
            val v = call.request.header("X-Name")
            // ruleid: kotlin-command-injection
            Runtime.getRuntime().exec("ping -c 1 $v")
        }
        get("/c") {
            val v = call.request.header("X-Count")?.toIntOrNull()
            // ok: kotlin-command-injection
            Runtime.getRuntime().exec("ping -c 1 $v")
        }
    }

    suspend fun webfluxQuery(request: ServerRequest): ServerResponse {
        val v = request.queryParamOrNull("q")
        // ruleid: kotlin-command-injection
        Runtime.getRuntime().exec("ping -c 1 $v")
        return ServerResponse.ok().buildAndAwait()
    }

    fun webfluxPath(request: ServerRequest) {
        val v = request.pathVariable("id")
        // ruleid: kotlin-command-injection
        Runtime.getRuntime().exec("ping -c 1 $v")
    }

    fun http4kHandler(): HttpHandler = { req: Request ->
        val v = req.query("q")
        // ruleid: kotlin-command-injection
        Runtime.getRuntime().exec("ping -c 1 $v")
        Response(OK)
    }

    fun javalin(app: Javalin) {
        app.get("/x") { ctx ->
            val v = ctx.queryParam("q")
            // ruleid: kotlin-command-injection
            Runtime.getRuntime().exec("ping -c 1 $v")
        }
    }

    @Get("/hello/{v}")
    fun micronaut(v: String): String {
        // ruleid: kotlin-command-injection
        Runtime.getRuntime().exec("ping -c 1 $v")
        return "ok"
    }

    @GET
    fun quarkus(@RestQuery v: String) {
        // ruleid: kotlin-command-injection
        Runtime.getRuntime().exec("ping -c 1 $v")
    }

    @Get("/n/{v}")
    fun micronautNumber(v: Int) {
        // ok: kotlin-command-injection
        Runtime.getRuntime().exec("ping -c 1 $v")
    }

    fun notARequest(client: SearchClient) {
        val v = client.query("q")
        // ok: kotlin-command-injection
        Runtime.getRuntime().exec("ping -c 1 $v")
    }
}


// --- Vert.x, JAX-RS (UriInfo), Micronaut (HttpRequest) and expression-body handlers ---

fun vertxParam(ctx: io.vertx.ext.web.RoutingContext) {
    val v = ctx.request().getParam("v")
    // ruleid: kotlin-command-injection
    Runtime.getRuntime().exec("ping -c 1 $v")
}

fun vertxBody(ctx: io.vertx.ext.web.RoutingContext) {
    val b = ctx.body().asString()
    // ruleid: kotlin-command-injection
    Runtime.getRuntime().exec("ping -c 1 $b")
}

fun vertxHeader(rc: io.vertx.ext.web.RoutingContext) {
    val h = rc.request().getHeader("X-Value")
    // ruleid: kotlin-command-injection
    Runtime.getRuntime().exec("ping -c 1 $h")
}

fun vertxNumber(ctx: io.vertx.ext.web.RoutingContext) {
    val n = ctx.request().getParam("n").toInt()
    // ok: kotlin-command-injection
    Runtime.getRuntime().exec("ping -c 1 $n")
}

@GET
fun jaxrsUriInfo(@Context uriInfo: jakarta.ws.rs.core.UriInfo) {
    val q = uriInfo.queryParameters.getFirst("q")
    // ruleid: kotlin-command-injection
    Runtime.getRuntime().exec("ping -c 1 $q")
}

@Get("/mn")
fun micronautRequest(request: io.micronaut.http.HttpRequest<*>) {
    val p = request.parameters.get("p")
    // ruleid: kotlin-command-injection
    Runtime.getRuntime().exec("ping -c 1 $p")
}

@GET
fun jaxrsExpressionBody(@QueryParam("e") e: String) =
    // ruleid: kotlin-command-injection
    Runtime.getRuntime().exec("ping -c 1 $e")

@Get("/mn/{id}")
fun micronautExpressionBody(id: String) =
    // ruleid: kotlin-command-injection
    Runtime.getRuntime().exec("ping -c 1 $id")

fun notAHandler(request: OutgoingCall) {
    val v = request.label
    // ok: kotlin-command-injection
    Runtime.getRuntime().exec("ping -c 1 $v")
}

class OutgoingCall(val label: String)

// --- Adversarial cases ---

@RestController
class ExtraCommands {

    @GetMapping("/r5/mutable")
    fun mutableList(@RequestParam name: String) {
        // ruleid: kotlin-command-injection
        ProcessBuilder(mutableListOf("bash", "-c", "convert $name out.png")).start()
    }

    @GetMapping("/r5/added")
    fun scriptAddedToList(@RequestParam archive: String) {
        val command = mutableListOf<String>()
        command.add("/bin/sh")
        command.add("-c")
        // ruleid: kotlin-command-injection
        command.add("tar xf $archive")
        ProcessBuilder(command).start()
    }

    @GetMapping("/r5/os")
    fun flagChosenPerSystem(@RequestParam host: String, windows: Boolean) {
        val command = ArrayList<String>()
        if (windows) {
            command.add("cmd.exe")
            command.add("/c")
        } else {
            command.add("sh")
            command.add("-c")
        }
        // ruleid: kotlin-command-injection
        command.add("ping " + host)
        ProcessBuilder(command).start()
    }

    @GetMapping("/r5/builder-command")
    fun commandMethod(@RequestParam dir: String) {
        val pb = ProcessBuilder()
        // ruleid: kotlin-command-injection
        pb.command("sh", "-c", "ls $dir")
        pb.start()
    }

    @GetMapping("/r5/split")
    fun wholeCommandSplit(@RequestParam cmd: String) {
        // ruleid: kotlin-command-injection
        ProcessBuilder(cmd.split(" ")).start()
    }

    @GetMapping("/r5/split-exec")
    fun wholeCommandSplitExec(@RequestParam cmd: String) {
        // ruleid: kotlin-command-injection
        Runtime.getRuntime().exec(cmd.split(" ").toTypedArray())
    }

    @GetMapping("/r5/star")
    fun starProjection(@RequestParam cmd: String) {
        // ruleid: kotlin-command-injection
        ProcessBuilder(*cmd.split(" ").toTypedArray()).start()
    }

    @GetMapping("/r5/env")
    fun environmentArray(@RequestParam path: String) {
        // ruleid: kotlin-command-injection
        Runtime.getRuntime().exec("report", arrayOf("PATH=$path"))
    }

    @GetMapping("/r5/var")
    fun runtimeInVariable(@RequestParam host: String) {
        val runtime = Runtime.getRuntime()
        val line = String.format("nslookup %s", host)
        // ruleid: kotlin-command-injection
        runtime.exec(line)
    }

    @GetMapping("/r5/elvis")
    fun elvis(@RequestParam(required = false) host: String?) {
        val target = host ?: "localhost"
        // ruleid: kotlin-command-injection
        Runtime.getRuntime().exec("ping -c 1 $target")
    }

    @GetMapping("/r5/fq")
    fun fullyQualified(@RequestParam tool: String) {
        // ruleid: kotlin-command-injection
        java.lang.ProcessBuilder(tool, "--version").start()
    }

    // --- negatives ---

    @GetMapping("/r5/args-list")
    fun argumentInList(@RequestParam host: String) {
        val command = mutableListOf("ping", "-c", "1")
        // ok: kotlin-command-injection
        command.add(host)
        ProcessBuilder(command).start()
    }

    @GetMapping("/r5/allow")
    fun allowlist(@RequestParam action: String) {
        val tool = when (action) {
            "status" -> "/usr/bin/status"
            "restart" -> "/usr/bin/restart"
            else -> throw IllegalArgumentException("unknown action")
        }
        // ok: kotlin-command-injection
        ProcessBuilder(tool, "--now").start()
    }

    @GetMapping("/r5/enum")
    fun enumValue(@RequestParam mode: Mode) {
        // The parameter type is an enum, which the rule cannot tell from a data class.
        // todook: kotlin-command-injection
        Runtime.getRuntime().exec("backup --mode ${mode.name}")
    }

    @GetMapping("/r5/const-map")
    fun constantMap(@RequestParam key: String) {
        val tool = TOOLS[key] ?: return
        // ok: kotlin-command-injection
        ProcessBuilder(tool, "--version").start()
    }

    @GetMapping("/r5/regex")
    fun validatedHost(@RequestParam host: String) {
        if (!HOSTNAME.matches(host)) throw IllegalArgumentException("bad host")
        // ok: kotlin-command-injection
        Runtime.getRuntime().exec("ping -c 1 $host")
    }

    @GetMapping("/r5/config")
    fun fromConfiguration(@Value("\${tools.convert}") convert: String) {
        // ok: kotlin-command-injection
        ProcessBuilder(convert, "--version").start()
    }

    @GetMapping("/r5/lookalike")
    fun unrelatedExec(@RequestParam q: String, tx: Transaction) {
        // ok: kotlin-command-injection
        tx.exec(q)
    }

    @GetMapping("/r5/other-list")
    fun unrelatedListAdd(@RequestParam tag: String) {
        val flags = mutableListOf("-c")
        // ok: kotlin-command-injection
        val tags = mutableListOf<String>().apply { add(tag) }
        println(flags + tags)
    }

    companion object {
        val TOOLS = mapOf("convert" to "/usr/bin/convert")
        val HOSTNAME = Regex("[a-z0-9.-]+")
    }
}

// Android: a deep link or an extra of the starting intent reaches a command.
class ExtraDeepLinkActivity : AppCompatActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val uri = intent.data
        val binary = uri!!.getQueryParameter("binary")
        val argument = uri.getQueryParameter("param")
        // ruleid: kotlin-command-injection
        Runtime.getRuntime().exec(filesDir.parent + "/files/" + binary + " " + argument)

        val tool = intent.getStringExtra("tool")
        // ruleid: kotlin-command-injection
        ProcessBuilder("sh", "-c", "run $tool").start()

        val retries = intent.getIntExtra("retries", 1)
        // ok: kotlin-command-injection
        Runtime.getRuntime().exec("sync --retries $retries")

        val verbose = intent.getBooleanExtra("verbose", false)
        // ok: kotlin-command-injection
        Runtime.getRuntime().exec(if (verbose) "sync -v" else "sync")
    }
}

// --- Flows that cross a function or a class (cross-file analysis) ---
@RestController
class CommandInjectionFlowController(private val commandInjectionService: CommandInjectionFlowService) {

    // The request value is handed to a private method of the controller.
    @GetMapping("/flow/private")
    fun viaPrivateMethod(@RequestParam input: String) {
        runPrivate(input)
    }

    private fun runPrivate(value: String) {
        // ruleid: kotlin-command-injection
        Runtime.getRuntime().exec("ping -c 1 " + value)
    }

    // The request value is handed to an injected service.
    @GetMapping("/flow/service")
    fun viaService(@RequestParam input: String) {
        commandInjectionService.apply(input)
    }

    // The request value is handed to a top-level function.
    @GetMapping("/flow/top-level")
    fun viaTopLevel(@RequestParam input: String) {
        commandInjectionTopLevel(input)
    }

    // Two calls deep, through a suspend function: controller -> service -> object.
    @GetMapping("/flow/two-calls")
    suspend fun viaTwoCalls(@RequestParam input: String) {
        commandInjectionService.forward(input)
    }

    // A helper that returns its argument keeps the taint.
    @GetMapping("/flow/identity")
    fun viaIdentity(@RequestParam input: String) {
        val same = unchanged(input)
        // ruleid: kotlin-command-injection
        Runtime.getRuntime().exec("ping -c 1 " + same)
    }

    private fun unchanged(s: String): String {
        return s
    }

    // A helper that returns a constant, whatever it was given, drops it.
    @GetMapping("/flow/constant")
    fun viaConstant(@RequestParam input: String) {
        val constant = constantValue(input)
        // ok: kotlin-command-injection
        Runtime.getRuntime().exec("ping -c 1 " + constant)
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
        // ok: kotlin-command-injection
        Runtime.getRuntime().exec("ping -c 1 " + number.toString())
    }

    // The record the service looked up is stored data, but the flow into the
    // lookup itself is followed.
    @GetMapping("/flow/lookup")
    fun viaLookup(@RequestParam input: String) {
        val record = commandInjectionService.findRecord(input)
        // ok: kotlin-command-injection
        Runtime.getRuntime().exec("ping -c 1 " + record.name)
    }

    // Known limits of the cross-function analysis: an extension function called
    // on the request value, and the value returned by an expression-bodied function.
    @GetMapping("/flow/extension")
    fun viaExtension(@RequestParam input: String) {
        input.commandInjectionExtension()
    }

    @GetMapping("/flow/expression-body")
    fun viaExpressionBody(@RequestParam input: String) {
        val wrapped = wrap(input)
        // todoruleid: kotlin-command-injection
        Runtime.getRuntime().exec("ping -c 1 " + wrapped)
    }

    private fun wrap(s: String): String = s + "/"
}

@Service
class CommandInjectionFlowService {
    fun apply(value: String) {
        // ruleid: kotlin-command-injection
        Runtime.getRuntime().exec("ping -c 1 " + value)
    }

    suspend fun forward(value: String) {
        CommandInjectionFlowHelper.run(value)
    }

    fun findRecord(key: String): FlowRecord {
        // ruleid: kotlin-command-injection
        Runtime.getRuntime().exec("ping -c 1 " + key)
        return FlowRecord("stored")
    }
}

object CommandInjectionFlowHelper {
    fun run(value: String) {
        // ruleid: kotlin-command-injection
        Runtime.getRuntime().exec("ping -c 1 " + value)
    }
}

fun commandInjectionTopLevel(value: String) {
    // ruleid: kotlin-command-injection
    Runtime.getRuntime().exec("ping -c 1 " + value)
}

class FlowRecord(val name: String)

fun String.commandInjectionExtension() {
    // todoruleid: kotlin-command-injection
    Runtime.getRuntime().exec("ping -c 1 " + this)
}
