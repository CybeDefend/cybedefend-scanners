// Annotated test file for scala-ldap-injection. Deliberately vulnerable: do not run.
package example.ldap

import javax.inject.Inject
import javax.naming.directory.{DirContext, SearchControls}

import com.unboundid.ldap.sdk.Filter
import play.api.mvc._

class DirectoryController @Inject() (cc: ControllerComponents, ctx: DirContext) extends AbstractController(cc) {
  private val controls = new SearchControls()

  def find = Action { request =>
    val user = request.getQueryString("user").getOrElse("")
    // ruleid: scala-ldap-injection
    val res = ctx.search("ou=people,dc=example,dc=com", s"(uid=$user)", controls)
    Ok(res.hasMore.toString)
  }

  def login(user: String, password: String) = Action {
    val filter = "(&(uid=" + user + ")(userPassword=" + password + "))"
    // ruleid: scala-ldap-injection
    val res = ctx.search("dc=example,dc=com", filter, controls)
    Ok(res.hasMore.toString)
  }

  def group(name: String) = Action {
    // ruleid: scala-ldap-injection
    val f = Filter.create(s"(cn=$name)")
    Ok(f.toString)
  }

  def lookup = Action { implicit request =>
    val dn = request.body.asFormUrlEncoded.flatMap(_.get("dn")).flatMap(_.headOption).getOrElse("")
    // ruleid: scala-ldap-injection
    Ok(ctx.lookup("cn=" + dn + ",ou=people,dc=example,dc=com").toString)
  }

  // --- negatives ---

  def encoded(user: String) = Action {
    val safe = Filter.encodeValue(user)
    // ok: scala-ldap-injection
    val res = ctx.search("ou=people,dc=example,dc=com", s"(uid=$safe)", controls)
    Ok(res.hasMore.toString)
  }

  def parameterized(user: String) = Action {
    // ok: scala-ldap-injection
    val res = ctx.search("ou=people,dc=example,dc=com", "(uid={0})", Array[AnyRef](user), controls)
    Ok(res.hasMore.toString)
  }

  def equality(user: String) = Action {
    // ok: scala-ldap-injection
    val f = Filter.createEqualityFilter("uid", user)
    Ok(f.toString)
  }

  def constant = Action {
    // ok: scala-ldap-injection
    val res = ctx.search("ou=people,dc=example,dc=com", "(objectClass=person)", controls)
    Ok(res.hasMore.toString)
  }

  def number(id: String) = Action {
    val n = id.toLong
    // ok: scala-ldap-injection
    val res = ctx.search("ou=people,dc=example,dc=com", s"(employeeNumber=$n)", controls)
    Ok(res.hasMore.toString)
  }

  // Not an action.
  def internal(uid: String) = {
    // ok: scala-ldap-injection
    ctx.search("ou=people,dc=example,dc=com", s"(uid=$uid)", controls)
  }
}

// --- Adversarial cases ---
class Round5DirectoryController @Inject() (cc: ControllerComponents, ctx: DirContext) extends AbstractController(cc) {
  def bind(username: String) = Action { request =>
    val env = new java.util.Hashtable[String, String]()
    // ruleid: scala-ldap-injection
    env.put(Context.SECURITY_PRINCIPAL, s"uid=$username,ou=people,dc=example,dc=org")
    Ok("bound")
  }

  def serviceBind = Action { request =>
    val env = new java.util.Hashtable[String, String]()
    // ok: scala-ldap-injection
    env.put(Context.SECURITY_PRINCIPAL, config.get[String]("ldap.managerDn"))
    Ok("bound")
  }

  def filterArguments(uid: String) = Action { request =>
    // ok: scala-ldap-injection
    val res = ctx.search("ou=people,dc=example,dc=org", "(uid={0})", Array[AnyRef](uid), new SearchControls())
    Ok(res.hasMore.toString)
  }

  def optionFilter = Action { request =>
    request.getQueryString("uid").map { uid =>
      // ruleid: scala-ldap-injection
      val res = ctx.search("ou=people,dc=example,dc=org", s"(uid=$uid)", new SearchControls())
      Ok(res.hasMore.toString)
    }.getOrElse(BadRequest(""))
  }
}
