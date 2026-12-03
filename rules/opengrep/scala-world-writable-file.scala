// Annotated test file for scala-world-writable-file. Deliberately vulnerable: do not run.
package example.perms

import java.io.File
import java.nio.file.{Files, Path}
import java.nio.file.attribute.{PosixFilePermission, PosixFilePermissions}

object Perms {
  def run(p: Path, f: File): Unit = {
    // ruleid: scala-world-writable-file
    Files.setPosixFilePermissions(p, PosixFilePermissions.fromString("rwxrwxrwx"))
    // ruleid: scala-world-writable-file
    Files.setPosixFilePermissions(p, PosixFilePermissions.fromString("rw-rw-rw-"))
    // ruleid: scala-world-writable-file
    val perms = Set(PosixFilePermission.OWNER_READ, PosixFilePermission.OTHERS_WRITE)
    // ruleid: scala-world-writable-file
    f.setWritable(true, false)

    // ok: scala-world-writable-file
    Files.setPosixFilePermissions(p, PosixFilePermissions.fromString("rw-r-----"))
    // ok: scala-world-writable-file
    Files.setPosixFilePermissions(p, PosixFilePermissions.fromString("rwxr-xr-x"))
    // ok: scala-world-writable-file
    f.setWritable(true, true)
    // ok: scala-world-writable-file
    f.setWritable(true)
  }
}

// --- Adversarial cases ---
object Round5Permissions {
  // ok: scala-world-writable-file
  def ownerOnly(path: Path) = Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-------"))

  // ok: scala-world-writable-file
  def groupWritable(path: Path) = Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-rw-r--"))

  // ruleid: scala-world-writable-file
  def everyone(path: Path) = Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rwxrwxrwx"))

  // ok: scala-world-writable-file
  def ownerWritable(file: java.io.File) = file.setWritable(true, true)
}
