// Annotated test file for kotlin-world-writable-file. Deliberately vulnerable: do not run.
package com.example.files

import java.io.File
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermission
import java.nio.file.attribute.PosixFilePermission.OTHERS_WRITE
import java.nio.file.attribute.PosixFilePermissions
import java.util.EnumSet
import kotlin.io.path.setPosixFilePermissions

class Permissions {
    fun examples(p: Path, f: File) {
        // ruleid: kotlin-world-writable-file
        Files.setPosixFilePermissions(p, PosixFilePermissions.fromString("rwxrwxrwx"))
        // ruleid: kotlin-world-writable-file
        p.setPosixFilePermissions(PosixFilePermissions.fromString("rw-rw-rw-"))
        val perms = mutableSetOf(PosixFilePermission.OWNER_READ)
        // ruleid: kotlin-world-writable-file
        perms.add(PosixFilePermission.OTHERS_WRITE)
        // ruleid: kotlin-world-writable-file
        perms += OTHERS_WRITE
        // ruleid: kotlin-world-writable-file
        Files.setPosixFilePermissions(p, EnumSet.of(PosixFilePermission.OWNER_WRITE, PosixFilePermission.OTHERS_WRITE))
        // ruleid: kotlin-world-writable-file
        p.setPosixFilePermissions(setOf(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE, PosixFilePermission.OTHERS_WRITE))
        // ruleid: kotlin-world-writable-file
        f.setWritable(true, false)
        // ruleid: kotlin-world-writable-file
        File("/tmp/shared").apply { mkdirs() }.setWritable(true, false)

        // ok: kotlin-world-writable-file
        Files.setPosixFilePermissions(p, PosixFilePermissions.fromString("rw-r-----"))
        // ok: kotlin-world-writable-file
        p.setPosixFilePermissions(PosixFilePermissions.fromString("rwxr-xr-x"))
        // ok: kotlin-world-writable-file
        p.setPosixFilePermissions(setOf(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE))
        // ok: kotlin-world-writable-file
        f.setWritable(true, true)
        // ok: kotlin-world-writable-file
        f.setWritable(true)
        // ok: kotlin-world-writable-file
        f.setWritable(false, false)
        // ok: kotlin-world-writable-file
        perms.remove(PosixFilePermission.OTHERS_WRITE)
        // ok: kotlin-world-writable-file
        perms -= OTHERS_WRITE
        // ok: kotlin-world-writable-file
        val check = PosixFilePermission.OTHERS_WRITE in Files.getPosixFilePermissions(p)
    }
}

// --- Adversarial cases ---
object Round5Permissions {
    fun ownerOnly(path: Path) {
        // ok: kotlin-world-writable-file
        Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-------"))
    }

    fun groupWritable(path: Path) {
        // ok: kotlin-world-writable-file
        Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-rw-r--"))
    }

    fun everyone(path: Path) {
        // ruleid: kotlin-world-writable-file
        Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rwxrwxrwx"))
    }

    fun ownerWritable(file: File) {
        // ok: kotlin-world-writable-file
        file.setWritable(true, true)
    }

    fun readOnly(file: File) {
        // ok: kotlin-world-writable-file
        file.setWritable(false, false)
    }
}
