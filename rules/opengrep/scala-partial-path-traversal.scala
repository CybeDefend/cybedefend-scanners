// Annotated test file for scala-partial-path-traversal. Deliberately vulnerable: do not run.
package com.example.files

import java.io.{File, IOException}
import java.nio.file.Path
import java.util.zip.ZipEntry

class Extractor {

  def inline(destination: File, entry: ZipEntry): File = {
    val file = new File(destination, entry.getName)
    // ruleid: scala-partial-path-traversal
    if (!file.getCanonicalPath.startsWith(destination.getCanonicalPath)) {
      throw new IOException("outside of the target directory")
    }
    file
  }

  def throughVariables(destination: File, name: String): File = {
    val file = new File(destination, name)
    val destinationCanonicalPath = destination.getCanonicalPath
    val fileCanonicalPath = file.getCanonicalPath
    // ruleid: scala-partial-path-traversal
    if (!fileCanonicalPath.startsWith(destinationCanonicalPath)) {
      throw new IOException("outside of the target directory")
    }
    file
  }

  def baseInVariable(base: File, name: String): File = {
    val basePath: String = base.getCanonicalPath
    val requested = new File(base, name)
    // ruleid: scala-partial-path-traversal
    if (requested.getCanonicalPath.startsWith(basePath)) requested
    else throw new IOException("refused")
  }

  def targetInVariable(base: File, name: String): File = {
    val requestedPath = new File(base, name).getAbsolutePath
    // ruleid: scala-partial-path-traversal
    if (!requestedPath.startsWith(base.getAbsolutePath)) {
      throw new IOException("refused")
    }
    new File(requestedPath)
  }

  def withParentheses(base: File, name: String): File = {
    val requested = new File(base, name)
    // ruleid: scala-partial-path-traversal
    require(requested.getCanonicalPath().startsWith(base.getCanonicalPath()), "refused")
    requested
  }

  def mixedParentheses(base: File, name: String): Boolean =
    // ruleid: scala-partial-path-traversal
    new File(base, name).getCanonicalPath.startsWith(base.getAbsolutePath())

  def insideOption(base: File, name: String): Option[File] =
    // ruleid: scala-partial-path-traversal
    Some(new File(base, name)).filter(f => f.getCanonicalPath.startsWith(base.getCanonicalPath))

  def insideMatchGuard(base: File, name: String): File =
    new File(base, name) match {
      // ruleid: scala-partial-path-traversal
      case f if f.getCanonicalPath.startsWith(base.getCanonicalPath) => f
      case _ => throw new IOException("refused")
    }

  // --- negatives ---

  def withSeparator(destination: File, entry: ZipEntry): File = {
    val file = new File(destination, entry.getName)
    // ok: scala-partial-path-traversal
    if (!file.getCanonicalPath.startsWith(destination.getCanonicalPath + File.separator)) {
      throw new IOException("outside of the target directory")
    }
    file
  }

  def separatorInVariable(base: File, name: String): File = {
    val basePath = base.getCanonicalPath + File.separator
    val requested = new File(base, name)
    // ok: scala-partial-path-traversal
    if (requested.getCanonicalPath.startsWith(basePath)) requested
    else throw new IOException("refused")
  }

  def separatorInterpolated(base: File, name: String): File = {
    val requested = new File(base, name)
    // ok: scala-partial-path-traversal
    if (requested.getCanonicalPath.startsWith(s"${base.getCanonicalPath}/")) requested
    else throw new IOException("refused")
  }

  def pathSegments(destination: Path, entry: ZipEntry): Path = {
    val target = destination.resolve(entry.getName).normalize
    // ok: scala-partial-path-traversal
    if (!target.startsWith(destination)) {
      throw new IOException("outside of the target directory")
    }
    target
  }

  def canonicalFilesAsPaths(destination: File, name: String): File = {
    val file = new File(destination, name)
    // ok: scala-partial-path-traversal
    if (!file.getCanonicalFile.toPath.startsWith(destination.getCanonicalFile.toPath)) {
      throw new IOException("outside of the target directory")
    }
    file
  }

  def constantPrefix(file: File): Boolean =
    // ok: scala-partial-path-traversal
    file.getCanonicalPath.startsWith("/proc/")

  def plainNames(file: File, other: File): Boolean =
    // ok: scala-partial-path-traversal
    file.getName.startsWith(other.getName)

  def unrelatedStrings(a: String, b: String): Boolean =
    // ok: scala-partial-path-traversal
    a.startsWith(b)
}

// java.nio paths compared as strings (shape seen in the fix of a real advisory).
class NioExtractor {
  def validate(toDirectory: Path, name: String): Path = {
    val canonicalDirPath = toDirectory.normalize().toString
    val target = toDirectory.resolve(name)
    // ruleid: scala-partial-path-traversal
    if (!target.normalize().toString.startsWith(canonicalDirPath)) {
      throw new RuntimeException(s"Entry ($name) is outside of the target directory")
    }
    target
  }

  def inlineStrings(base: Path, name: String): Boolean =
    // ruleid: scala-partial-path-traversal
    base.resolve(name).normalize.toString.startsWith(base.toAbsolutePath.toString)

  def perSegment(base: Path, name: String): Boolean =
    // ok: scala-partial-path-traversal
    base.resolve(name).normalize().startsWith(base.normalize())

  def withSeparator(base: Path, name: String): Boolean = {
    val prefix = base.normalize().toString + File.separator
    // ok: scala-partial-path-traversal
    base.resolve(name).normalize().toString.startsWith(prefix)
  }
}
