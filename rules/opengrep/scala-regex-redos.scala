// Annotated test file for scala-regex-redos. Deliberately vulnerable: do not run.
import java.util.regex.Pattern
import scala.util.matching.Regex

object Validators {
  // ruleid: scala-regex-redos
  val Words = "^(\\w+\\s?)*$".r

  // ruleid: scala-regex-redos
  val Email = """^([a-zA-Z0-9_.-]+)*@example\.com$""".r

  // ruleid: scala-regex-redos
  val Classic = new Regex("^(a+)+$")

  def javaPattern(input: String): Boolean =
    // ruleid: scala-regex-redos
    Pattern.compile("(\\d*)*x").matcher(input).find()

  def strip(input: String): String =
    // ruleid: scala-regex-redos
    input.replaceAll("<!--(.|\\s)*-->", "")

  def matchesAll(input: String): Boolean =
    // ruleid: scala-regex-redos
    input.matches("^(?:\\s*\\w+)*;")

  def domain(input: String): Boolean =
    // ok: scala-regex-redos
    input.matches("^([a-z0-9-]+\\.)+[a-z]{2,}$")

  // ok: scala-regex-redos
  val Separated = """^(\w+\s+)*$""".r

  // ok: scala-regex-redos
  val Possessive = """^(\w++\s?)*$""".r

  // ok: scala-regex-redos
  val Atomic = """^(?>\w+\s?)*$""".r

  // ok: scala-regex-redos
  val Bounded = "^(a{1,3}){1,3}$".r

  // ok: scala-regex-redos
  val Methods = "^(GET|POST)+$".r

  def dynamic(input: String, pattern: String): Boolean =
    // ok: scala-regex-redos
    pattern.r.findFirstIn(input).isDefined

  def interpolated(input: String, name: String): Boolean =
    // ok: scala-regex-redos
    s"^($name)+$$".r.findFirstIn(input).isDefined
}
