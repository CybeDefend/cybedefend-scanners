// Annotated test file for kotlin-ssrf. Deliberately vulnerable: do not run.
package com.example.ssrf

import io.ktor.client.*
import io.ktor.client.request.*
import io.ktor.server.application.*
import io.ktor.server.routing.*
import java.net.URI
import java.net.URL
import java.net.URLEncoder
import org.springframework.web.bind.annotation.*
import org.springframework.web.client.RestTemplate
import org.springframework.web.reactive.function.client.WebClient

@RestController
class FetchController(private val restTemplate: RestTemplate, private val webClient: WebClient) {
    @GetMapping("/fetch")
    fun fetch(@RequestParam url: String): String {
        // ruleid: kotlin-ssrf
        return URL(url).readText()
    }

    @GetMapping("/proxy")
    fun proxy(@RequestParam target: String): String? {
        // ruleid: kotlin-ssrf
        return restTemplate.getForObject(target, String::class.java)
    }

    @GetMapping("/status")
    fun status(@RequestParam host: String): Any {
        // ruleid: kotlin-ssrf
        return webClient.get().uri("http://$host/status").retrieve()
    }

    @GetMapping("/conn")
    fun conn(@RequestParam("cb") cb: String): Int {
        val u = URL(cb)
        // ruleid: kotlin-ssrf
        val c = u.openConnection() as java.net.HttpURLConnection
        return c.responseCode
    }

    // --- negatives ---

    @GetMapping("/ok1")
    fun fixedHost(@RequestParam id: String): String? {
        // ok: kotlin-ssrf
        return restTemplate.getForObject("https://api.example.com/users/$id", String::class.java)
    }

    @GetMapping("/ok2")
    fun template(@RequestParam id: String): String? {
        // ok: kotlin-ssrf
        return restTemplate.getForObject("https://api.example.com/users/{id}", String::class.java, id)
    }

    fun internal(configured: String): String {
        // ok: kotlin-ssrf
        return URL(configured).readText()
    }
}

fun Application.proxyRoutes(client: HttpClient) {
    routing {
        get("/k") {
            val target = call.request.queryParameters["url"]!!
            // ruleid: kotlin-ssrf
            client.get(target)
        }
        get("/k-ok") {
            val q = call.request.queryParameters["q"]!!
            // ok: kotlin-ssrf
            client.get("https://search.example.com/api?q=" + URLEncoder.encode(q, "UTF-8"))
        }
        get("/k-map") {
            val key = call.parameters["key"]
            val cache = mapOf("a" to "b")
            // ok: kotlin-ssrf
            cache.get(key)
        }
    }
}

// Request inputs of Ktor 3 / WebFlux / http4k / Javalin / Micronaut / Quarkus handlers.
class FrameworkSources(private val jdbcTemplate: JdbcTemplate, private val response: HttpServletResponse) {
    fun Route.ktorRoutes() {
        get("/a/{id}") {
            val v = call.pathParameters["id"]
            // ruleid: kotlin-ssrf
            URL(v).readText()
        }
        get("/b") {
            val v = call.request.header("X-Name")
            // ruleid: kotlin-ssrf
            URL(v).readText()
        }
        get("/c") {
            val v = call.request.header("X-Count")?.toIntOrNull()
            // ok: kotlin-ssrf
            URL(v).readText()
        }
    }

    suspend fun webfluxQuery(request: ServerRequest): ServerResponse {
        val v = request.queryParamOrNull("q")
        // ruleid: kotlin-ssrf
        URL(v).readText()
        return ServerResponse.ok().buildAndAwait()
    }

    fun webfluxPath(request: ServerRequest) {
        val v = request.pathVariable("id")
        // ruleid: kotlin-ssrf
        URL(v).readText()
    }

    fun http4kHandler(): HttpHandler = { req: Request ->
        val v = req.query("q")
        // ruleid: kotlin-ssrf
        URL(v).readText()
        Response(OK)
    }

    fun javalin(app: Javalin) {
        app.get("/x") { ctx ->
            val v = ctx.queryParam("q")
            // ruleid: kotlin-ssrf
            URL(v).readText()
        }
    }

    @Get("/hello/{v}")
    fun micronaut(v: String): String {
        // ruleid: kotlin-ssrf
        URL(v).readText()
        return "ok"
    }

    @GET
    fun quarkus(@RestQuery v: String) {
        // ruleid: kotlin-ssrf
        URL(v).readText()
    }

    @Get("/n/{v}")
    fun micronautNumber(v: Int) {
        // ok: kotlin-ssrf
        URL(v).readText()
    }

    fun notARequest(client: SearchClient) {
        val v = client.query("q")
        // ok: kotlin-ssrf
        URL(v).readText()
    }
}


// --- Vert.x, JAX-RS (UriInfo), Micronaut (HttpRequest) and expression-body handlers ---

fun vertxParam(ctx: io.vertx.ext.web.RoutingContext) {
    val v = ctx.request().getParam("v")
    // ruleid: kotlin-ssrf
    URL(v).readText()
}

fun vertxBody(ctx: io.vertx.ext.web.RoutingContext) {
    val b = ctx.body().asString()
    // ruleid: kotlin-ssrf
    URL(b).readText()
}

fun vertxHeader(rc: io.vertx.ext.web.RoutingContext) {
    val h = rc.request().getHeader("X-Value")
    // ruleid: kotlin-ssrf
    URL(h).readText()
}

fun vertxNumber(ctx: io.vertx.ext.web.RoutingContext) {
    val n = ctx.request().getParam("n").toInt()
    // ok: kotlin-ssrf
    URL(n).readText()
}

@GET
fun jaxrsUriInfo(@Context uriInfo: jakarta.ws.rs.core.UriInfo) {
    val q = uriInfo.queryParameters.getFirst("q")
    // ruleid: kotlin-ssrf
    URL(q).readText()
}

@Get("/mn")
fun micronautRequest(request: io.micronaut.http.HttpRequest<*>) {
    val p = request.parameters.get("p")
    // ruleid: kotlin-ssrf
    URL(p).readText()
}

@GET
fun jaxrsExpressionBody(@QueryParam("e") e: String) =
    // ruleid: kotlin-ssrf
    URL(e).readText()

@Get("/mn/{id}")
fun micronautExpressionBody(id: String) =
    // ruleid: kotlin-ssrf
    URL(id).readText()

fun notAHandler(request: OutgoingCall) {
    val v = request.label
    // ok: kotlin-ssrf
    URL(v).readText()
}

class OutgoingCall(val label: String)

// --- Adversarial cases ---

@RestController
class ExtraFetch(
    private val restTemplate: RestTemplate,
    private val webClient: WebClient,
    private val httpClient: HttpClient,
    private val okHttp: OkHttpClient,
) {
    @GetMapping("/r5/exchange")
    fun exchange(@RequestParam url: String): Any? =
        // ruleid: kotlin-ssrf
        restTemplate.exchange(url, HttpMethod.GET, null, String::class.java).body

    @GetMapping("/r5/uri-url")
    fun uriToUrl(@RequestParam url: String): String =
        // ruleid: kotlin-ssrf
        URI(url).toURL().readText()

    @GetMapping("/r5/uri-create")
    fun uriCreateToUrl(@RequestParam url: String): ByteArray =
        // ruleid: kotlin-ssrf
        URI.create(url).toURL().openStream().use { it.readBytes() }

    @GetMapping("/r5/fq")
    fun fullyQualified(@RequestParam url: String): String =
        // ruleid: kotlin-ssrf
        java.net.URL(url).readText()

    @GetMapping("/r5/okhttp-chain")
    fun okHttpChain(@RequestParam target: String): String? {
        // ruleid: kotlin-ssrf
        val request = Request.Builder().get().url(target).build()
        return okHttp.newCall(request).execute().body?.string()
    }

    @GetMapping("/r5/okhttp-var")
    fun okHttpBuilderVariable(@RequestParam target: String): String? {
        val builder = Request.Builder()
        // ruleid: kotlin-ssrf
        builder.url(target)
        return okHttp.newCall(builder.build()).execute().body?.string()
    }

    @GetMapping("/r5/image")
    fun imageFromUrl(@RequestParam src: String): Int {
        // ruleid: kotlin-ssrf
        val image = ImageIO.read(URL(src))
        return image.width
    }

    @GetMapping("/r5/resource")
    fun urlResource(@RequestParam src: String): Resource =
        // ruleid: kotlin-ssrf
        UrlResource(src)

    @GetMapping("/r5/apache")
    fun apacheGet(@RequestParam src: String) {
        // ruleid: kotlin-ssrf
        val get = HttpGet(src)
        apache.execute(get)
    }

    @GetMapping("/r5/host-part")
    fun hostFromRequest(@RequestParam host: String): String? =
        // ruleid: kotlin-ssrf
        restTemplate.getForObject("https://$host/api/status", String::class.java)

    @GetMapping("/r5/elvis")
    fun elvis(@RequestParam(required = false) url: String?): String? {
        val target = url ?: "https://example.org/"
        // ruleid: kotlin-ssrf
        return restTemplate.getForObject(target, String::class.java)
    }

    @GetMapping("/r5/webclient-base")
    fun webClientBase(@RequestParam url: String): Any =
        // ruleid: kotlin-ssrf
        WebClient.builder().baseUrl(url).build().get().retrieve()

    // --- negatives ---

    @GetMapping("/r5/ok-path")
    fun pathOnly(@RequestParam id: String): String? =
        // ok: kotlin-ssrf
        restTemplate.getForObject("https://api.example.org/items/$id", String::class.java)

    @GetMapping("/r5/ok-template")
    fun uriTemplate(@RequestParam id: String): String? =
        // ok: kotlin-ssrf
        restTemplate.getForObject("https://api.example.org/items/{id}", String::class.java, id)

    @GetMapping("/r5/ok-builder")
    fun builderFromConstantBase(@RequestParam q: String): String? {
        val uri = UriComponentsBuilder.fromHttpUrl("https://api.example.org/search").queryParam("q", q).build().toUri()
        // ok: kotlin-ssrf
        return restTemplate.getForObject(uri, String::class.java)
    }

    @GetMapping("/r5/ok-host")
    fun hostAllowlist(@RequestParam url: String): String? {
        val host = URI(url).host
        if (host !in ALLOWED_HOSTS) throw IllegalArgumentException("host not allowed")
        // ok: kotlin-ssrf
        return restTemplate.getForObject(url, String::class.java)
    }

    @GetMapping("/r5/ok-host-inline")
    fun hostCheckedInline(@RequestParam url: String): String? {
        if (URI(url).host != "cdn.example.org") throw IllegalArgumentException("host not allowed")
        // ok: kotlin-ssrf
        return restTemplate.getForObject(url, String::class.java)
    }

    @GetMapping("/r5/ok-validator")
    fun validated(@RequestParam url: String): String? {
        urlValidator.validateExternalUrl(url)
        // ok: kotlin-ssrf
        return restTemplate.getForObject(url, String::class.java)
    }

    @GetMapping("/r5/ok-map")
    fun constantMap(@RequestParam service: String): String? {
        val base = SERVICES[service] ?: throw IllegalArgumentException("unknown")
        // ok: kotlin-ssrf
        return restTemplate.getForObject(base, String::class.java)
    }

    @GetMapping("/r5/ok-config")
    fun configured(@Value("\${upstream.url}") upstream: String): String? =
        // ok: kotlin-ssrf
        restTemplate.getForObject(upstream, String::class.java)

    @GetMapping("/r5/ok-lookalike")
    fun cacheClient(@RequestParam key: String, cacheClient: CacheClient): Any? =
        // ok: kotlin-ssrf
        cacheClient.get(key)

    companion object {
        val ALLOWED_HOSTS = setOf("cdn.example.org")
        val SERVICES = mapOf("billing" to "https://billing.internal.example.org/health")
    }
}

fun Route.extraKtor(client: io.ktor.client.HttpClient) {
    get("/r5/ktor-block") {
        val target = call.request.queryParameters["u"]!!
        // ruleid: kotlin-ssrf
        val body = client.get { url(target) }
        call.respondText(body.bodyAsText())
    }
    get("/r5/ktor-ok") {
        val id = call.parameters["id"]!!
        // ok: kotlin-ssrf
        val body = client.get("https://api.example.org/items/$id")
        call.respondText(body.bodyAsText())
    }
}

// --- Flows that cross a function or a class (cross-file analysis) ---
@RestController
class SsrfFlowController(private val ssrfService: SsrfFlowService) {

    // The request value is handed to a private method of the controller.
    @GetMapping("/flow/private")
    fun viaPrivateMethod(@RequestParam input: String) {
        runPrivate(input)
    }

    private fun runPrivate(value: String) {
        // ruleid: kotlin-ssrf
        URL(value).readText()
    }

    // The request value is handed to an injected service.
    @GetMapping("/flow/service")
    fun viaService(@RequestParam input: String) {
        ssrfService.apply(input)
    }

    // The request value is handed to a top-level function.
    @GetMapping("/flow/top-level")
    fun viaTopLevel(@RequestParam input: String) {
        ssrfTopLevel(input)
    }

    // Two calls deep, through a suspend function: controller -> service -> object.
    @GetMapping("/flow/two-calls")
    suspend fun viaTwoCalls(@RequestParam input: String) {
        ssrfService.forward(input)
    }

    // A helper that returns its argument keeps the taint.
    @GetMapping("/flow/identity")
    fun viaIdentity(@RequestParam input: String) {
        val same = unchanged(input)
        // ruleid: kotlin-ssrf
        URL(same).readText()
    }

    private fun unchanged(s: String): String {
        return s
    }

    // A helper that returns a constant, whatever it was given, drops it.
    @GetMapping("/flow/constant")
    fun viaConstant(@RequestParam input: String) {
        val constant = constantValue(input)
        // ok: kotlin-ssrf
        URL(constant).readText()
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
        // ok: kotlin-ssrf
        URL(number.toString()).readText()
    }

    // The record the service looked up is stored data, but the flow into the
    // lookup itself is followed.
    @GetMapping("/flow/lookup")
    fun viaLookup(@RequestParam input: String) {
        val record = ssrfService.findRecord(input)
        // ok: kotlin-ssrf
        URL(record.name).readText()
    }

    // Known limits of the cross-function analysis: an extension function called
    // on the request value, and the value returned by an expression-bodied function.
    @GetMapping("/flow/extension")
    fun viaExtension(@RequestParam input: String) {
        input.ssrfExtension()
    }

    @GetMapping("/flow/expression-body")
    fun viaExpressionBody(@RequestParam input: String) {
        val wrapped = wrap(input)
        // ruleid: kotlin-ssrf
        URL(wrapped).readText()
    }

    private fun wrap(s: String): String = s + "/"
}

@Service
class SsrfFlowService {
    fun apply(value: String) {
        // ruleid: kotlin-ssrf
        URL(value).readText()
    }

    suspend fun forward(value: String) {
        SsrfFlowHelper.run(value)
    }

    fun findRecord(key: String): FlowRecord {
        // ruleid: kotlin-ssrf
        URL(key).readText()
        return FlowRecord("stored")
    }
}

object SsrfFlowHelper {
    fun run(value: String) {
        // ruleid: kotlin-ssrf
        URL(value).readText()
    }
}

fun ssrfTopLevel(value: String) {
    // ruleid: kotlin-ssrf
    URL(value).readText()
}

class FlowRecord(val name: String)

fun String.ssrfExtension() {
    // todoruleid: kotlin-ssrf
    URL(this).readText()
}

// --- awaitBody: the handled request, not the answer of a WebClient chain ---
class PaymentStatusClient(private val webClient: WebClient, private val endpointUrl: String) {
    suspend fun status(): String {
        // ok: kotlin-ssrf
        return webClient.get().uri(endpointUrl).retrieve().awaitBody<String>()
    }

    suspend fun statusMono(): String? {
        // ok: kotlin-ssrf
        return webClient.get().uri(endpointUrl).retrieve().bodyToMono<String>().block()
    }
}

class WebFluxProxyHandler(private val webClient: WebClient) {
    suspend fun proxy(request: org.springframework.web.reactive.function.server.ServerRequest): String {
        val target = request.awaitBody<String>()
        // ruleid: kotlin-ssrf
        return webClient.get().uri(target).retrieve().awaitBody<String>()
    }
}

// --- A storage client pointed at an endpoint chosen by the caller ---
data class StorageConfigDto(val endpoint: String, val connectionString: String)

@RestController
class StorageConfigController {
    @PostMapping("/storage/test")
    fun test(@RequestBody dto: StorageConfigDto) {
        // ruleid: kotlin-ssrf
        val s3 = S3Client.builder().endpointOverride(URI.create(dto.endpoint)).build()
        // ruleid: kotlin-ssrf
        val azure = BlobServiceClientBuilder().connectionString(dto.connectionString).buildClient()
        // ok: kotlin-ssrf
        val fixed = S3Client.builder().endpointOverride(URI.create("https://s3.eu-west-1.amazonaws.com")).build()
    }
}
