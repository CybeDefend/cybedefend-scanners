// Annotated test file for scala-unsafe-deserialization. Deliberately vulnerable: do not run.
package example.deser

import java.io.{ByteArrayInputStream, FileInputStream, ObjectInputStream}
import javax.inject.Inject

import akka.http.scaladsl.server.Directives._
import com.thoughtworks.xstream.XStream
import org.yaml.snakeyaml.Yaml
import org.yaml.snakeyaml.constructor.SafeConstructor
import play.api.libs.json.Json
import play.api.mvc._

class SessionController @Inject() (cc: ControllerComponents) extends AbstractController(cc) {

  def restore = Action(parse.raw) { request =>
    val bytes = request.body.asBytes().get.toArray
    // ruleid: scala-unsafe-deserialization
    val in = new ObjectInputStream(new ByteArrayInputStream(bytes))
    Ok(in.readObject().toString)
  }

  def cookie = Action { request =>
    val data = java.util.Base64.getDecoder.decode(request.cookies.get("state").map(_.value).getOrElse(""))
    // ruleid: scala-unsafe-deserialization
    val obj = new ObjectInputStream(new ByteArrayInputStream(data)).readObject()
    Ok(obj.toString)
  }

  def xml = Action { implicit request =>
    val body = request.body.asText.getOrElse("")
    val xstream = new XStream()
    // ruleid: scala-unsafe-deserialization
    val obj = xstream.fromXML(body)
    Ok(obj.toString)
  }

  def yaml(doc: String) = Action {
    // ruleid: scala-unsafe-deserialization
    val v = new Yaml().load(doc)
    Ok(v.toString)
  }

  // --- negatives ---

  def safeYaml(doc: String) = Action {
    val yaml = new Yaml(new SafeConstructor(new org.yaml.snakeyaml.LoaderOptions()))
    // ok: scala-unsafe-deserialization
    val v = yaml.load(doc)
    Ok(v.toString)
  }

  def json = Action(parse.json) { request =>
    // ok: scala-unsafe-deserialization
    val v = Json.fromJson[Map[String, String]](request.body)
    Ok(v.toString)
  }

  // Reads a file the application wrote itself.
  def localCache = Action {
    // ok: scala-unsafe-deserialization
    val in = new ObjectInputStream(new FileInputStream("/var/cache/app/state.bin"))
    Ok(in.readObject().toString)
  }

  // Not an action.
  def decode(bytes: Array[Byte]): AnyRef = {
    // ok: scala-unsafe-deserialization
    new ObjectInputStream(new ByteArrayInputStream(bytes)).readObject()
  }
}

object Rpc {
  val route =
    entity(as[Array[Byte]]) { payload =>
      // ruleid: scala-unsafe-deserialization
      val ois = new java.io.ObjectInputStream(new ByteArrayInputStream(payload))
      complete(ois.readObject().toString)
    }
}

// --- Adversarial cases ---

class Round5DeserializeController @Inject() (cc: ControllerComponents) extends AbstractController(cc) {
  def hessian = Action(parse.raw) { request =>
    val bytes = request.body.asBytes().get.toArray
    // ruleid: scala-unsafe-deserialization
    val in = new Hessian2Input(new ByteArrayInputStream(bytes))
    Ok(in.readObject().toString)
  }

  def base64Cookie = Action { request =>
    val raw = java.util.Base64.getDecoder.decode(request.cookies.get("state").get.value)
    // ruleid: scala-unsafe-deserialization
    val ois = new ObjectInputStream(new ByteArrayInputStream(raw))
    Ok(ois.readObject().toString)
  }

  def json = Action(parse.json) { request =>
    // ok: scala-unsafe-deserialization
    val order = request.body.as[Order]
    Ok(order.id)
  }

  def localState = Action { request =>
    // ok: scala-unsafe-deserialization
    val ois = new ObjectInputStream(new FileInputStream("/var/app/state.bin"))
    Ok(ois.readObject().toString)
  }
}
