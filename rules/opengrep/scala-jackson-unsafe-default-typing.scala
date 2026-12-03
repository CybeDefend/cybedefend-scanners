// Annotated test file for scala-jackson-unsafe-default-typing. Deliberately vulnerable: do not run.
package example.jackson

import com.fasterxml.jackson.annotation.{JsonSubTypes, JsonTypeInfo}
import com.fasterxml.jackson.databind.ObjectMapper
import com.fasterxml.jackson.databind.jsontype.BasicPolymorphicTypeValidator
import com.fasterxml.jackson.databind.jsontype.impl.LaissezFaireSubTypeValidator

object Mappers {
  // ok: scala-jackson-unsafe-default-typing
  val comment = "enableDefaultTyping is not called here"

  val mapper = new ObjectMapper()
  // ruleid: scala-jackson-unsafe-default-typing
  mapper.enableDefaultTyping()
  // ruleid: scala-jackson-unsafe-default-typing
  mapper.activateDefaultTyping(LaissezFaireSubTypeValidator.instance, ObjectMapper.DefaultTyping.NON_FINAL)

  val safe = new ObjectMapper()
  val ptv = BasicPolymorphicTypeValidator.builder().allowIfSubType("com.example.model.").build()
  // ok: scala-jackson-unsafe-default-typing
  safe.activateDefaultTyping(ptv, ObjectMapper.DefaultTyping.NON_FINAL)
}

// ruleid: scala-jackson-unsafe-default-typing
@JsonTypeInfo(use = JsonTypeInfo.Id.CLASS, property = "@class")
trait Event

// ok: scala-jackson-unsafe-default-typing
@JsonTypeInfo(use = JsonTypeInfo.Id.NAME, property = "type")
@JsonSubTypes(Array(new JsonSubTypes.Type(value = classOf[Created], name = "created")))
trait Command

// ruleid: scala-jackson-unsafe-default-typing
@JsonTypeInfo(use = JsonTypeInfo.Id.MINIMAL_CLASS)
trait Shape

// ruleid: scala-jackson-unsafe-default-typing
@JsonTypeInfo(use = JsonTypeInfo.Id.CLASS, include = JsonTypeInfo.As.PROPERTY)
sealed trait Message

// ok: scala-jackson-unsafe-default-typing
@JsonTypeInfo(use = JsonTypeInfo.Id.NONE)
trait Plain

case class Created(id: String) extends Command

// --- Adversarial cases ---
object Round5Mappers {
  def restricted: ObjectMapper = {
    val validator = BasicPolymorphicTypeValidator.builder().allowIfSubType("com.example.events.").build()
    // ok: scala-jackson-unsafe-default-typing
    new ObjectMapper().activateDefaultTyping(validator, ObjectMapper.DefaultTyping.NON_FINAL)
  }

  // ok: scala-jackson-unsafe-default-typing
  def plain: ObjectMapper = new ObjectMapper().registerModule(DefaultScalaModule)

  // ruleid: scala-jackson-unsafe-default-typing
  def open: ObjectMapper = new ObjectMapper().enableDefaultTyping()
}
