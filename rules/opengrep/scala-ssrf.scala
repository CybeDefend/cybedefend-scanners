// Annotated test file for scala-ssrf. Deliberately vulnerable: do not run.
package example.ssrf

import java.net.{URL, URLEncoder}
import javax.inject.Inject
import scala.io.Source

import akka.http.scaladsl.Http
import akka.http.scaladsl.model._
import akka.http.scaladsl.server.Directives._
import play.api.libs.ws.WSClient
import play.api.mvc._
import sttp.client3._

class ProxyController @Inject() (cc: ControllerComponents, ws: WSClient) extends AbstractController(cc) {

  def fetch = Action.async { request =>
    val target = request.getQueryString("url").getOrElse("")
    // ruleid: scala-ssrf
    ws.url(target).get().map(r => Ok(r.body))
  }

  def preview(link: String) = Action {
    // ruleid: scala-ssrf
    val html = Source.fromURL(link).mkString
    Ok(html)
  }

  def avatar = Action { implicit request =>
    val src = request.body.asFormUrlEncoded.flatMap(_.get("avatar")).flatMap(_.headOption).get
    // ruleid: scala-ssrf
    val conn = new URL(src).openConnection()
    // ruleid: scala-ssrf
    val in = new URL(src).openStream()
    Ok("")
  }

  def webhook(host: String) = Action.async {
    // ruleid: scala-ssrf
    ws.url(s"https://$host/hooks/test").post("{}").map(_ => Ok)
  }

  def sttpFetch(target: String) = Action {
    val backend = HttpClientSyncBackend()
    // ruleid: scala-ssrf
    val resp = basicRequest.get(uri"$target").send(backend)
    Ok(resp.body.toString)
  }

  def sttpHost(host: String) = Action {
    val backend = HttpClientSyncBackend()
    // ruleid: scala-ssrf
    val resp = basicRequest.get(uri"https://$host/status").send(backend)
    Ok(resp.body.toString)
  }

  // --- negatives ---

  def fixedHost(user: String) = Action.async {
    // ok: scala-ssrf
    ws.url(s"https://api.github.com/users/$user").get().map(r => Ok(r.body))
  }

  def fixedHostConcat(id: String) = Action.async {
    // ok: scala-ssrf
    ws.url("https://api.internal.example.com/items/" + id).get().map(r => Ok(r.body))
  }

  def encoded(q: String) = Action.async {
    val term = URLEncoder.encode(q, "UTF-8")
    // ok: scala-ssrf
    ws.url(term).get().map(r => Ok(r.body))
  }

  def sttpPath(name: String) = Action {
    val backend = HttpClientSyncBackend()
    // ok: scala-ssrf
    val resp = basicRequest.get(uri"https://api.example.com/users/$name").send(backend)
    Ok(resp.body.toString)
  }

  def configured(path: String) = Action.async {
    // ok: scala-ssrf
    ws.url(s"${AppConfig.backendUrl}/v1/$path").get().map(r => Ok(r.body))
  }

  def helper(path: String, file: String) = Action.async {
    val workerUrl = getWorkerUrl(path, file)
    // ok: scala-ssrf
    ws.url(workerUrl).get().map(r => Ok(r.body))
  }

  private val whiteList = Set("youtube.com", "vimeo.com")

  def guarded(r: String) = Action.async {
    val host = new java.net.URI(r).getHost
    host match {
      case h if whiteList.contains(h) =>
        // ok: scala-ssrf
        ws.url(r).get().map(resp => Ok(resp.body))
      case _ => Future.successful(BadRequest)
    }
  }

  def constant = Action.async {
    // ok: scala-ssrf
    ws.url("https://status.example.com/health").get().map(r => Ok(r.body))
  }

  private val allowedHosts = Set("a.example.com", "b.example.com")

  def allowlisted(host: String) = Action.async {
    if (allowedHosts.contains(host)) {
      // ok: scala-ssrf
      ws.url(s"https://$host/info").get().map(r => Ok(r.body))
    } else Future.successful(BadRequest)
  }

  // Not an action: the URL comes from configuration.
  def ping(endpoint: String) = {
    // ok: scala-ssrf
    ws.url(endpoint).get()
  }
}

object ProxyRoutes {
  def route(implicit system: akka.actor.ActorSystem) =
    parameter("target") { target =>
      // ruleid: scala-ssrf
      val f = Http().singleRequest(HttpRequest(uri = target))
      complete("queued")
    } ~
      path("mirror" / Segment) { host =>
        // ruleid: scala-ssrf
        val f = Http().singleRequest(HttpRequest(HttpMethods.GET, s"http://$host/"))
        complete("queued")
      } ~
      entity(as[String]) { body =>
        // ok: scala-ssrf
        val f = Http().singleRequest(HttpRequest(uri = "https://backend.example.com/ingest", entity = body))
        complete("queued")
      }
}

object ScalajClient {
  def call(request: play.api.mvc.Request[_]) = {
    val u = request.getQueryString("u").get
    // ruleid: scala-ssrf
    scalaj.http.Http(u).asString
    // ruleid: scala-ssrf
    requests.get(u)
    // ruleid: scala-ssrf
    val svc = url(u).GET
    // ok: scala-ssrf
    val fixed = url("https://api.example.com/v1").GET
    // ok: scala-ssrf
    val local = url
  }
}

// --- Adversarial cases ---

class ExtraFetchController @Inject() (cc: ControllerComponents, ws: WSClient)(implicit ec: ExecutionContext)
    extends AbstractController(cc) {

  def javaUrl(target: String) = Action { request =>
    // ruleid: scala-ssrf
    val in = new URL(target).openStream()
    Ok(in.readAllBytes())
  }

  def javaUri(target: String) = Action { request =>
    // ruleid: scala-ssrf
    val conn = new java.net.URI(target).toURL.openConnection()
    Ok(conn.getContentType)
  }

  def hostPart(host: String) = Action.async { request =>
    // ruleid: scala-ssrf
    ws.url(s"https://$host/api/status").get().map(r => Ok(r.body))
  }

  def optionDefault = Action.async { request =>
    val target = request.getQueryString("u").getOrElse("https://example.org/")
    // ruleid: scala-ssrf
    ws.url(target).get().map(r => Ok(r.body))
  }

  def sttpClient(target: String) = Action { request =>
    // ruleid: scala-ssrf
    val response = basicRequest.get(uri"$target").send(backend)
    Ok(response.code.toString)
  }

  // --- negatives ---

  def pathOnly(id: String) = Action.async { request =>
    // ok: scala-ssrf
    ws.url(s"https://api.example.org/items/$id").get().map(r => Ok(r.body))
  }

  def queryParameter(q: String) = Action.async { request =>
    // ok: scala-ssrf
    ws.url("https://api.example.org/search").addQueryStringParameters("q" -> q).get().map(r => Ok(r.body))
  }

  def hostAllowlist(target: String) = Action.async { request =>
    val host = new java.net.URI(target).getHost
    if (!allowedHosts.contains(host)) throw new IllegalArgumentException("host not allowed")
    // ok: scala-ssrf
    ws.url(target).get().map(r => Ok(r.body))
  }

  def validated(target: String) = Action.async { request =>
    urlValidator.validate(target)
    // The helper is recognised when its result is used (val checked = validate(target)), not as a statement.
    // todook: scala-ssrf
    ws.url(target).get().map(r => Ok(r.body))
  }

  def mapped(service: String) = Action.async { request =>
    val base = serviceUrls.getOrElse(service, throw new IllegalArgumentException("unknown"))
    // ok: scala-ssrf
    ws.url(base).get().map(r => Ok(r.body))
  }

  def configured = Action.async { request =>
    // ok: scala-ssrf
    ws.url(config.get[String]("upstream.url")).get().map(r => Ok(r.body))
  }
}

// --- Flows across methods and classes (inter-procedural analysis) ---

class SsrfFlowController @Inject() (cc: ControllerComponents, service: SsrfFlowService)
    extends AbstractController(cc) {

  // the sink is in a class of another file in a real project; the finding is
  // reported where the value is used (SsrfFlowService.run)
  def viaService(value: String) = Action {
    service.run(value)
    Ok("")
  }

  def viaPrivateMethod(value: String) = Action {
    runLocal(decorate(value))
    Ok("")
  }

  def valueBuiltByHelper(value: String) = Action {
    val built = decorate(value)
    // ruleid: scala-ssrf
    Source.fromURL(built).mkString
    Ok("")
  }

  def constantFromHelper(value: String) = Action {
    val fixed = fixedValue(value)
    // ok: scala-ssrf
    Source.fromURL(fixed).mkString
    Ok("")
  }

  def numberFromHelper(value: String) = Action {
    val n = service.toNumber(value)
    // ok: scala-ssrf
    Source.fromURL(n.toString).mkString
    Ok("")
  }

  private def decorate(v: String): String = v + "-suffix"

  private def fixedValue(v: String): String = "fixed"

  private def runLocal(v: String): Unit = {
    // ruleid: scala-ssrf
    Source.fromURL(v).mkString
  }
}

class SsrfFlowService {
  def run(v: String): Unit = {
    // ruleid: scala-ssrf
    Source.fromURL(v).mkString
  }

  def toNumber(v: String): Int = v.toInt

  def neverCalledWithRequestData(v: String): Unit = {
    // ok: scala-ssrf
    Source.fromURL(v).mkString
  }
}

// --- The request value lands in the path of a URL whose host the code chose ---
class SsrfPathPartController @Inject() (cc: ControllerComponents, ws: WSClient, apiRoot: String)
    extends AbstractController(cc) {
  def comments(userId: String) = Action.async {
    val path = s"/profile/$userId/comments"
    // ok: scala-ssrf
    ws.url(apiRoot + path).get().map(r => Ok(r.body))
  }

  def task(id: String) = Action.async {
    // ok: scala-ssrf
    ws.url(apiRoot + "/tasks/" + id).get().map(r => Ok(r.body))
  }

  def anywhere(target: String) = Action.async {
    // ruleid: scala-ssrf
    ws.url(target + "/tasks/" + "1").get().map(r => Ok(r.body))
  }

  def hostSuffix(domain: String) = Action.async {
    val url = s"https://api.$domain/status"
    // ruleid: scala-ssrf
    ws.url(url).get().map(r => Ok(r.body))
  }
}

class SsrfBaseAddress(ws: WSClient, base: String, cc: ControllerComponents) extends AbstractController(cc) {
  def puzzle(id: String) = Action.async {
    // ok: scala-ssrf
    ws.url(s"${base}/api/puzzles/$id").get().map(r => Ok(r.body))
  }

  def apiBase(id: String) = Action.async {
    val puzzlesApiBase = configuration.get[String]("puzzles.url")
    // ok: scala-ssrf
    ws.url(s"$puzzlesApiBase/api/puzzles/$id").get().map(r => Ok(r.body))
  }

  def anyTarget(target: String) = Action.async {
    // ruleid: scala-ssrf
    ws.url(s"$target/api/puzzles/1").get().map(r => Ok(r.body))
  }
}

// --- http4s: route and query parameter variables ---

object TargetParam extends QueryParamDecoderMatcher[String]("target")

class Http4sProxyRoutes(client: Client[IO]) {
  def routes: HttpRoutes[IO] = HttpRoutes.of[IO] {
    case GET -> Root / "proxy" :? TargetParam(target) =>
      // ruleid: scala-ssrf
      val html = Source.fromURL(target).mkString
      Ok(html)
    case GET -> Root / "host" / host =>
      // ruleid: scala-ssrf
      val page = Source.fromURL(new URL("https://" + host + "/status")).mkString
      Ok(page)
    case GET -> Root / "status" / IntVar(code) =>
      // ok: scala-ssrf
      val page = Source.fromURL(new URL("https://status.example.com/" + code)).mkString
      Ok(page)
  }
}

class SsrfConfiguredBaseWithCall(ws: WSClient, cc: ControllerComponents) extends AbstractController(cc) {
  def access(puzzleId: String) = Action.async {
    // ok: scala-ssrf
    ws.url(s"${Configuration.puzzlesApi.baseUrl.stripSuffix("/")}/v1/game/$puzzleId/access").get().map(r => Ok(r.body))
  }

  def anyHost(host: String) = Action.async {
    // ruleid: scala-ssrf
    ws.url(s"${host.stripSuffix("/")}/v1/game/1/access").get().map(r => Ok(r.body))
  }
}
