// Annotated test file for scala-sql-injection. Deliberately vulnerable: do not run.
package example.sqli

import java.sql.{Connection, Statement}
import javax.inject.Inject
import scala.concurrent.Future

import akka.http.scaladsl.server.Directives._
import anorm._
import doobie._
import doobie.implicits._
import org.scalatra.ScalatraServlet
import play.api.mvc._
import slick.jdbc.PostgresProfile.api._

class UserController @Inject() (cc: ControllerComponents, conn: Connection, db: Database)
    extends AbstractController(cc) {

  def search = Action { request =>
    val name = request.getQueryString("name").getOrElse("")
    val stmt = conn.createStatement()
    // ruleid: scala-sql-injection
    val rs = stmt.executeQuery("SELECT * FROM users WHERE name = '" + name + "'")
    Ok("done")
  }

  def byEmail = Action { implicit request =>
    val email = request.body.asFormUrlEncoded.flatMap(_.get("email")).flatMap(_.headOption).getOrElse("")
    val sql = s"SELECT id FROM users WHERE email = '$email'"
    // ruleid: scala-sql-injection
    conn.prepareStatement(sql).executeQuery()
    Ok("done")
  }

  // Route parameter of a Play action (conf/routes: GET /users/:id).
  def show(id: String) = Action.async { implicit request =>
    // ruleid: scala-sql-injection
    db.run(sql"SELECT name FROM users WHERE id = #$id".as[String]).map(n => Ok(n.mkString))
  }

  def sorted(order: String) = Action { request =>
    // ruleid: scala-sql-injection
    val rows = SQL(s"SELECT * FROM users ORDER BY $order").as(SqlParser.str("name").*)(conn)
    Ok(rows.mkString)
  }

  def header = Action { request =>
    val tenant = request.headers.get("X-Tenant").getOrElse("public")
    // ruleid: scala-sql-injection
    db.run(sqlu"DELETE FROM #${tenant}.sessions WHERE expired = true")
    Ok("")
  }

  def doobieSearch(term: String) = Action { request =>
    // ruleid: scala-sql-injection
    val q = (fr"SELECT * FROM users WHERE" ++ Fragment.const(s"name LIKE '%$term%'")).query[String]
    Ok(q.toString)
  }

  // --- negatives ---

  def bound(name: String) = Action.async { request =>
    // ok: scala-sql-injection
    db.run(sql"SELECT id FROM users WHERE name = $name".as[Long]).map(ids => Ok(ids.mkString))
  }

  def anormBound(name: String) = Action { request =>
    // ok: scala-sql-injection
    val rows = SQL("SELECT * FROM users WHERE name = {name}").on("name" -> name).as(SqlParser.str("name").*)(conn)
    Ok(rows.mkString)
  }

  def anormInterpolated(name: String) = Action { request =>
    // ok: scala-sql-injection
    val rows = SQL"SELECT * FROM users WHERE name = $name".as(SqlParser.str("name").*)(conn)
    Ok(rows.mkString)
  }

  def prepared = Action { request =>
    val name = request.getQueryString("name").getOrElse("")
    // ok: scala-sql-injection
    val ps = conn.prepareStatement("SELECT * FROM users WHERE name = ?")
    ps.setString(1, name)
    Ok("")
  }

  def page(page: Int) = Action { request =>
    // ok: scala-sql-injection
    conn.createStatement().executeQuery(s"SELECT * FROM users LIMIT 20 OFFSET ${page * 20}")
    Ok("")
  }

  def limit = Action { request =>
    val n = request.getQueryString("limit").map(_.toInt).getOrElse(20)
    // ok: scala-sql-injection
    conn.createStatement().executeQuery(s"SELECT * FROM users LIMIT $n")
    Ok("")
  }

  private val sortableColumns = Map("name" -> "name", "created" -> "created_at")

  def sortSafe(sort: String) = Action.async { request =>
    val column = sortableColumns.getOrElse(sort, "id")
    // ok: scala-sql-injection
    db.run(sql"SELECT * FROM users ORDER BY #$column".as[String]).map(r => Ok(r.mkString))
  }

  def direction(dir: String) = Action.async { request =>
    val d = dir match {
      case "asc" => "ASC"
      case _     => "DESC"
    }
    // ok: scala-sql-injection
    db.run(sql"SELECT * FROM users ORDER BY name #$d".as[String]).map(r => Ok(r.mkString))
  }

  // Not a controller action: the argument comes from internal code.
  def internal(table: String): Unit = {
    // ok: scala-sql-injection
    conn.createStatement().executeQuery(s"SELECT count(*) FROM $table")
  }

  def constant = Action { request =>
    val table = "users"
    // ok: scala-sql-injection
    conn.createStatement().executeQuery("SELECT count(*) FROM " + table)
    Ok("")
  }
}

object Routes {
  def route(conn: Connection) =
    path("items" / Segment) { category =>
      get {
        // ruleid: scala-sql-injection
        conn.createStatement().executeQuery(s"SELECT * FROM items WHERE category = '$category'")
        complete("ok")
      }
    } ~
      parameters("q", "sort") { (q, sort) =>
        val stmt: Statement = conn.createStatement()
        // ruleid: scala-sql-injection
        stmt.execute("SELECT * FROM items ORDER BY " + sort)
        complete("ok")
      } ~
      path("items" / IntNumber) { id =>
        // ok: scala-sql-injection
        conn.createStatement().executeQuery(s"SELECT * FROM items WHERE id = $id")
        complete("ok")
      } ~
      entity(as[String]) { body =>
        // ruleid: scala-sql-injection
        conn.createStatement().executeUpdate(body)
        complete("ok")
      }
}

class LegacyServlet(conn: Connection) extends ScalatraServlet {
  get("/repos/:owner") {
    val owner = params("owner")
    // Known limit: the inter-file analysis skips a statement written directly
    // in a class body, which is where a Scalatra route lives. Found without
    // --enable-interfile.
    // todoruleid: scala-sql-injection
    conn.createStatement().executeQuery(s"SELECT * FROM repos WHERE owner = '$owner'")
  }

  get("/count") {
    // ok: scala-sql-injection
    conn.createStatement().executeQuery("SELECT count(*) FROM repos")
  }
}

object Http4sService {
  def handle(req: Request[IO], xa: Transactor[IO]) = {
    val name = req.params.getOrElse("name", "")
    // ruleid: scala-sql-injection
    Query0[String](s"SELECT email FROM users WHERE name = '$name'").to[List].transact(xa)
    // ok: scala-sql-injection
    sql"SELECT email FROM users WHERE name = $name".query[String].to[List].transact(xa)
  }

  def bodyLambda(req: Request[IO], conn: Connection) =
    req.as[String].flatMap { body =>
      // ruleid: scala-sql-injection
      IO(conn.createStatement().executeQuery("SELECT * FROM t WHERE a = '" + body + "'"))
    }
}

// --- Adversarial cases ---

class ExtraSqlController @Inject() (cc: ControllerComponents, conn: Connection, db: Database, jdbcTemplate: JdbcTemplate)
    extends AbstractController(cc) {

  def conditions(name: String, city: Option[String]) = Action { request =>
    val parts = scala.collection.mutable.ListBuffer[String]()
    parts += s"name = '$name'"
    city.foreach(c => parts += s"city = '$c'")
    val sql = "SELECT * FROM users WHERE " + parts.mkString(" AND ")
    // ruleid: scala-sql-injection
    conn.createStatement().executeQuery(sql)
    Ok("done")
  }

  def builder(order: String) = Action { request =>
    val sb = new StringBuilder("SELECT * FROM users ORDER BY ")
    sb.append(order)
    // ruleid: scala-sql-injection
    conn.createStatement().executeQuery(sb.toString)
    Ok("done")
  }

  def multiline(name: String) = Action { request =>
    val sql =
      s"""SELECT id
         |FROM users
         |WHERE name = '$name'""".stripMargin
    // ruleid: scala-sql-injection
    conn.prepareStatement(sql).executeQuery()
    Ok("done")
  }

  def formatted(name: String) = Action { request =>
    val sql = "SELECT id FROM users WHERE name = '%s'".format(name)
    // ruleid: scala-sql-injection
    conn.createStatement().executeQuery(sql)
    Ok("done")
  }

  def springTemplate(name: String) = Action { request =>
    // ruleid: scala-sql-injection
    jdbcTemplate.queryForList(s"SELECT * FROM users WHERE name = '$name'")
    Ok("done")
  }

  def springTemplateUpdate(name: String) = Action { request =>
    // ruleid: scala-sql-injection
    jdbcTemplate.update(s"DELETE FROM users WHERE name = '$name'")
    Ok("done")
  }

  def optionDefault = Action { request =>
    val sort = request.getQueryString("sort").getOrElse("id")
    // ruleid: scala-sql-injection
    db.run(sql"SELECT name FROM users ORDER BY #$sort".as[String])
    Ok("done")
  }

  // --- negatives ---

  def bound(name: String) = Action { request =>
    // ok: scala-sql-injection
    db.run(sql"SELECT name FROM users WHERE name = $name".as[String])
    Ok("done")
  }

  def preparedBound(name: String) = Action { request =>
    // ok: scala-sql-injection
    val ps = conn.prepareStatement("SELECT id FROM users WHERE name = ?")
    ps.setString(1, name)
    Ok("done")
  }

  def matchAllowlist(order: String) = Action { request =>
    val column = order match {
      case "name"    => "name"
      case "created" => "created_at"
      case _         => "id"
    }
    // ok: scala-sql-injection
    conn.createStatement().executeQuery("SELECT * FROM users ORDER BY " + column)
    Ok("done")
  }

  def mapAllowlist(order: String) = Action { request =>
    val column = SortColumns.getOrElse(order, "id")
    // ok: scala-sql-injection
    conn.createStatement().executeQuery(s"SELECT * FROM users ORDER BY $column")
    Ok("done")
  }

  def setAllowlist(order: String) = Action { request =>
    if (!allowedColumns.contains(order)) throw new IllegalArgumentException("bad column")
    // ok: scala-sql-injection
    conn.createStatement().executeQuery(s"SELECT * FROM users ORDER BY $order")
    Ok("done")
  }

  def regexChecked(table: String) = Action { request =>
    require(table.matches("[a-z_]+"), "bad table")
    // ok: scala-sql-injection
    conn.createStatement().executeQuery(s"SELECT count(*) FROM $table")
    Ok("done")
  }

  def numeric(id: String) = Action { request =>
    val n = id.toLong
    // ok: scala-sql-injection
    conn.createStatement().executeQuery(s"SELECT * FROM users WHERE id = $n")
    Ok("done")
  }

  def placeholders(ids: Seq[String]) = Action { request =>
    val marks = ids.map(_ => "?").mkString(",")
    // ok: scala-sql-injection
    val ps = conn.prepareStatement(s"SELECT * FROM users WHERE id IN ($marks)")
    Ok("done")
  }

  def lookalike(q: String) = Action { request =>
    // ok: scala-sql-injection
    searchIndex.execute(s"title:$q")
    Ok("done")
  }
}

// --- Flows across methods and classes (inter-procedural analysis) ---

class SqlFlowController @Inject() (cc: ControllerComponents, service: SqlFlowService, conn: Connection)
    extends AbstractController(cc) {

  // the sink is in a class of another file in a real project; the finding is
  // reported where the value is used (SqlFlowService.run)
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
    // ruleid: scala-sql-injection
    conn.createStatement().executeQuery("SELECT * FROM t WHERE a = '" + built + "'")
    Ok("")
  }

  def constantFromHelper(value: String) = Action {
    val fixed = fixedValue(value)
    // ok: scala-sql-injection
    conn.createStatement().executeQuery("SELECT * FROM t WHERE a = '" + fixed + "'")
    Ok("")
  }

  def numberFromHelper(value: String) = Action {
    val n = service.toNumber(value)
    // ok: scala-sql-injection
    conn.createStatement().executeQuery("SELECT * FROM t WHERE a = '" + n.toString + "'")
    Ok("")
  }

  private def decorate(v: String): String = v + "-suffix"

  private def fixedValue(v: String): String = "fixed"

  private def runLocal(v: String): Unit = {
    // ruleid: scala-sql-injection
    conn.createStatement().executeQuery("SELECT * FROM t WHERE a = '" + v + "'")
  }
}

class SqlFlowService(conn: Connection) {
  def run(v: String): Unit = {
    // ruleid: scala-sql-injection
    conn.createStatement().executeQuery("SELECT * FROM t WHERE a = '" + v + "'")
  }

  def toNumber(v: String): Int = v.toInt

  def neverCalledWithRequestData(v: String): Unit = {
    // ok: scala-sql-injection
    conn.createStatement().executeQuery("SELECT * FROM t WHERE a = '" + v + "'")
  }
}

// --- http4s: route and query parameter variables ---

class Http4sUserRoutes(conn: Connection) {
  def routes: HttpRoutes[IO] = HttpRoutes.of[IO] {
    case GET -> Root / "users" / name =>
      val stmt = conn.createStatement()
      // ruleid: scala-sql-injection
      val rs = stmt.executeQuery("SELECT * FROM users WHERE name = '" + name + "'")
      Ok(rs.getString(1))
    case GET -> Root / "users" / LongVar(id) =>
      val stmt = conn.createStatement()
      // ok: scala-sql-injection
      val rs = stmt.executeQuery("SELECT * FROM users WHERE id = " + id)
      Ok(rs.getString(1))
  }
}
