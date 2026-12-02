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
    // ruleid: scala-sql-injection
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
