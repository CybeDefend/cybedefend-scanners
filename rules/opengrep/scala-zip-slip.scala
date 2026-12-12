// Annotated test file for scala-zip-slip. Deliberately vulnerable: do not run.
package example.zipslip

import java.io.{File, FileOutputStream, InputStream}
import java.nio.file.{Files, Path, Paths, StandardCopyOption}
import java.util.zip.{ZipEntry, ZipInputStream}

object Unzip {

  def extract(in: InputStream, dest: File): Unit = {
    val zis = new ZipInputStream(in)
    var entry = zis.getNextEntry
    while (entry != null) {
      val out = new File(dest, entry.getName)
      // ruleid: scala-zip-slip
      val fos = new FileOutputStream(out)
      fos.close()
      entry = zis.getNextEntry
    }
  }

  def extractNio(zis: ZipInputStream, target: Path): Unit = {
    Iterator.continually(zis.getNextEntry).takeWhile(_ != null).foreach { zipEntry =>
      val file = target.resolve(zipEntry.getName)
      // ruleid: scala-zip-slip
      Files.copy(zis, file, StandardCopyOption.REPLACE_EXISTING)
    }
  }

  def extractString(zis: ZipInputStream, dir: String): Unit = {
    val entry = zis.getNextEntry
    val name = entry.getName
    // ruleid: scala-zip-slip
    Files.copy(zis, Paths.get(dir + "/" + name))
  }

  // --- negatives ---

  def extractChecked(zis: ZipInputStream, dest: File): Unit = {
    val entry = zis.getNextEntry
    val out = new File(dest, entry.getName)
    if (!out.getCanonicalPath.startsWith(dest.getCanonicalPath + File.separator)) {
      throw new SecurityException("entry outside target dir")
    }
    // ok: scala-zip-slip
    val fos = new FileOutputStream(out)
    fos.close()
  }

  def extractNormalized(zis: ZipInputStream, target: Path): Unit = {
    val entry = zis.getNextEntry
    val p = target.resolve(entry.getName).normalize()
    if (!p.normalize().startsWith(target)) throw new SecurityException("zip slip")
    // ok: scala-zip-slip
    Files.copy(zis, p)
  }

  def flatten(zis: ZipInputStream, dest: File): Unit = {
    val entry = zis.getNextEntry
    val base = new File(entry.getName).getName
    // ok: scala-zip-slip
    val fos = new FileOutputStream(new File(dest, base))
    fos.close()
  }

  def listOnly(zis: ZipInputStream): Seq[String] = {
    val entry = zis.getNextEntry
    // ok: scala-zip-slip
    Seq(entry.getName)
  }
}

// --- Adversarial cases ---

object ExtraUnzip {
  def resolverByName(zis: ZipInputStream, dest: java.nio.file.Path): Unit = {
    var entry = zis.getNextEntry
    while (entry != null) {
      val target = PathSafety.resolveEntry(dest, entry.getName)
      // ok: scala-zip-slip
      Files.copy(zis, target)
      entry = zis.getNextEntry
    }
  }

  def plainResolve(zis: ZipInputStream, dest: java.nio.file.Path): Unit = {
    var entry = zis.getNextEntry
    while (entry != null) {
      val target = dest.resolve(entry.getName)
      // ruleid: scala-zip-slip
      Files.copy(zis, target)
      entry = zis.getNextEntry
    }
  }

  def iterator(zip: ZipFile, dest: File): Unit =
    zip.entries().asScala.foreach { entry =>
      val out = new File(dest, entry.getName)
      // ruleid: scala-zip-slip
      val fos = new FileOutputStream(out)
      fos.close()
    }

  def prefixWithSeparator(zip: ZipFile, dest: File): Unit =
    zip.entries().asScala.foreach { entry =>
      val out = new File(dest, entry.getName)
      if (!out.getCanonicalPath.startsWith(dest.getCanonicalPath + File.separator)) throw new SecurityException("zip slip")
      // ok: scala-zip-slip
      val fos = new FileOutputStream(out)
      fos.close()
    }

  def nameOnly(zip: ZipFile, dest: File): Unit =
    zip.entries().asScala.foreach { entry =>
      val out = new File(dest, new File(entry.getName).getName)
      // ok: scala-zip-slip
      val fos = new FileOutputStream(out)
      fos.close()
    }
}

// --- Flows across methods (inter-procedural analysis) ---

object HelperUnzip {
  def extract(zis: ZipInputStream, dest: File): Unit = {
    val entry = zis.getNextEntry
    write(zis, new File(dest, entry.getName))
    writeFlat(zis, new File(dest, new File(entry.getName).getName))
  }

  private def write(zis: ZipInputStream, target: File): Unit = {
    // ruleid: scala-zip-slip
    val out = new FileOutputStream(target)
    out.close()
  }

  private def writeFlat(zis: ZipInputStream, target: File): Unit = {
    // ok: scala-zip-slip
    val out = new FileOutputStream(target)
    out.close()
  }
}

// --- The entry's directory is created through a helper of the project; a
// checking function called on the target cleans it ---

object DirUnzip {
  def createDirectory(dir: File): Unit = {
    val path = dir.toPath
    // ruleid: scala-zip-slip
    Files.createDirectories(path)
  }

  def extract(zis: ZipInputStream, toDirectory: File): Unit = {
    val entry = zis.getNextEntry
    val name = entry.getName
    val target = new File(toDirectory, name)
    if (entry.isDirectory) createDirectory(target)
    // ruleid: scala-zip-slip
    else target.getParentFile.mkdirs()
  }
}

object CheckedDirUnzip {
  private def validateExtractPath(base: String, name: String, target: Path): Unit =
    if (!target.normalize().toString.startsWith(base))
      throw new RuntimeException(s"Entry ($name) is outside of the target directory")

  def extract(zis: ZipInputStream, toDirectory: Path): Unit = {
    val entry = zis.getNextEntry
    val name = entry.getName
    val target = toDirectory.resolve(name)
    validateExtractPath(toDirectory.normalize().toString, name, target)
    // ok: scala-zip-slip
    Files.createDirectories(target)
  }
}
