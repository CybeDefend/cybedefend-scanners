// Annotated test file for scala-decompression-bomb. Deliberately vulnerable: do not run.
package example.decompress

import java.io.{BufferedInputStream, ByteArrayInputStream, InputStream, OutputStream}
import java.nio.file.{Files, Path}
import java.util.zip.{GZIPInputStream, InflaterInputStream, ZipInputStream}
import scala.io.Source
import scala.util.Using
import com.google.common.io.ByteStreams
import org.apache.commons.io.IOUtils
import org.apache.commons.io.input.BoundedInputStream
import play.api.mvc._

class UploadController(cc: ControllerComponents) extends AbstractController(cc) {
  private val Max = 10 * 1024 * 1024

  def gz: Action[RawBuffer] = Action(parse.raw) { request =>
    val body = request.body.asBytes().get.toArray
    // ruleid: scala-decompression-bomb
    val data = new GZIPInputStream(new ByteArrayInputStream(body)).readAllBytes()
    Ok(data.length.toString)
  }

  def text(in: InputStream): String = {
    val gz = new GZIPInputStream(in)
    // ruleid: scala-decompression-bomb
    Source.fromInputStream(gz, "UTF-8").mkString
  }

  def inlineSource(in: InputStream): String =
    // ruleid: scala-decompression-bomb
    Source.fromInputStream(new InflaterInputStream(in)).mkString

  def copyOut(in: InputStream, out: OutputStream): Unit = {
    val gz = new BufferedInputStream(new GZIPInputStream(in))
    // ruleid: scala-decompression-bomb
    gz.transferTo(out)
  }

  def usingBlock(in: InputStream): Array[Byte] =
    Using.resource(new GZIPInputStream(in)) { gz =>
      // ruleid: scala-decompression-bomb
      IOUtils.toByteArray(gz)
    }

  def usingShort(in: InputStream): Array[Byte] =
    // ruleid: scala-decompression-bomb
    Using(new GZIPInputStream(in))(_.readAllBytes()).get

  def unzipAll(in: InputStream, dir: Path): Unit = {
    val zis = new ZipInputStream(in)
    var entry = zis.getNextEntry
    while (entry != null) {
      // ruleid: scala-decompression-bomb
      Files.copy(zis, dir.resolve(entry.getName))
      entry = zis.getNextEntry
    }
  }

  def readN(in: InputStream): Array[Byte] = {
    val gz = new GZIPInputStream(in)
    // ok: scala-decompression-bomb
    val data = gz.readNBytes(Max)
    if (gz.read() != -1) throw new IllegalArgumentException("too large")
    data
  }

  def bounded(in: InputStream): Array[Byte] = {
    val limited = new BoundedInputStream(new GZIPInputStream(in), Max)
    // ok: scala-decompression-bomb
    limited.readAllBytes()
  }

  def guava(in: InputStream): Array[Byte] = {
    val limited = ByteStreams.limit(new GZIPInputStream(in), Max)
    // ok: scala-decompression-bomb
    ByteStreams.toByteArray(limited)
  }

  def sizeChecked(in: InputStream, dir: Path): Unit = {
    val zis = new ZipInputStream(in)
    var entry = zis.getNextEntry
    while (entry != null) {
      if (entry.getSize < 0 || entry.getSize > Max) throw new IllegalArgumentException("entry too large")
      // ok: scala-decompression-bomb
      Files.copy(zis, dir.resolve(entry.getName))
      entry = zis.getNextEntry
    }
  }

  def bundled(): String = {
    val gz = new GZIPInputStream(getClass.getResourceAsStream("/data.gz"))
    // ok: scala-decompression-bomb
    Source.fromInputStream(gz).mkString
  }

  def plain(in: InputStream): Array[Byte] =
    // ok: scala-decompression-bomb
    in.readAllBytes()

  def parsed(in: InputStream): play.api.libs.json.JsValue =
    // A streaming parser is not reported by this rule.
    // ok: scala-decompression-bomb
    Using(new GZIPInputStream(in))(play.api.libs.json.Json.parse(_)).get
}
