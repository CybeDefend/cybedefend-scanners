// Annotated test file for kotlin-zip-slip. Deliberately vulnerable: do not run.
package com.example.archive

import org.apache.commons.compress.archivers.tar.TarArchiveEntry
import org.apache.commons.compress.archivers.tar.TarArchiveInputStream
import org.apache.commons.io.FilenameUtils
import java.io.File
import java.io.FileOutputStream
import java.io.InputStream
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.Paths
import java.nio.file.StandardCopyOption
import java.util.jar.JarFile
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipInputStream
import kotlin.io.path.createDirectories
import kotlin.io.path.outputStream

class Unzipper {
    fun whileLoop(input: InputStream, dest: File) {
        ZipInputStream(input).use { zis ->
            var entry = zis.nextEntry
            while (entry != null) {
                val file = File(dest, entry.name)
                if (entry.isDirectory) {
                    // ruleid: kotlin-zip-slip
                    file.mkdirs()
                } else {
                    // ruleid: kotlin-zip-slip
                    file.parentFile?.mkdirs()
                    // ruleid: kotlin-zip-slip
                    FileOutputStream(file).use { zis.copyTo(it) }
                }
                entry = zis.nextEntry
            }
        }
    }

    fun forLoop(zip: ZipFile, dest: Path) {
        for (entry in zip.entries()) {
            val target = dest.resolve(entry.name)
            // ruleid: kotlin-zip-slip
            Files.copy(zip.getInputStream(entry), target, StandardCopyOption.REPLACE_EXISTING)
        }
    }

    fun sequence(zip: ZipFile, dest: File) {
        zip.entries().asSequence().forEach { entry ->
            val out = File(dest, entry.name)
            // ruleid: kotlin-zip-slip
            out.writeBytes(zip.getInputStream(entry).readBytes())
        }
    }

    fun implicitIt(zip: ZipFile, dest: File) {
        zip.entries().toList().filter { !it.isDirectory }.forEach {
            // ruleid: kotlin-zip-slip
            File(dest, it.name).outputStream().use { o -> zip.getInputStream(it).copyTo(o) }
        }
    }

    fun generated(zis: ZipInputStream, dest: Path) {
        generateSequence { zis.nextEntry }.forEach { entry ->
            val target = dest.resolve(entry.name)
            // ruleid: kotlin-zip-slip
            target.parent.createDirectories()
            // ruleid: kotlin-zip-slip
            target.outputStream().use { zis.copyTo(it) }
        }
    }

    fun typed(entry: ZipEntry, dest: String, data: ByteArray) {
        val path = "$dest/${entry.name}"
        // ruleid: kotlin-zip-slip
        File(path).writeBytes(data)
    }

    fun tar(tis: TarArchiveInputStream, dest: File) {
        var entry: TarArchiveEntry? = tis.nextTarEntry
        while (entry != null) {
            val name = entry.name
            // ruleid: kotlin-zip-slip
            FileOutputStream(File(dest, name)).use { tis.copyTo(it) }
            entry = tis.nextTarEntry
        }
    }

    fun renamed(entry: ZipEntry, tmp: File, dest: File) {
        // ruleid: kotlin-zip-slip
        tmp.renameTo(File(dest, entry.name))
    }

    // --- negatives ---

    fun normalizedCheck(zis: ZipInputStream, dest: Path) {
        var entry = zis.nextEntry
        while (entry != null) {
            val target = dest.resolve(entry.name).normalize()
            if (!target.startsWith(dest.normalize())) {
                throw SecurityException("Bad zip entry: ${entry.name}")
            }
            // ok: kotlin-zip-slip
            Files.copy(zis, target)
            entry = zis.nextEntry
        }
    }

    fun canonicalCheck(zip: ZipFile, dest: File) {
        val destPath = dest.canonicalPath + File.separator
        for (entry in zip.entries()) {
            val file = File(dest, entry.name)
            if (!file.canonicalPath.startsWith(destPath)) continue
            // ok: kotlin-zip-slip
            file.parentFile.mkdirs()
            // ok: kotlin-zip-slip
            file.outputStream().use { zip.getInputStream(entry).copyTo(it) }
        }
    }

    fun requireCheck(zis: ZipInputStream, dest: File) {
        generateSequence { zis.nextEntry }.forEach { entry ->
            val file = File(dest, entry.name)
            require(file.canonicalFile.toPath().startsWith(dest.canonicalFile.toPath())) { "zip slip" }
            // ok: kotlin-zip-slip
            file.outputStream().use { zis.copyTo(it) }
        }
    }

    fun kotlinFileStartsWith(zis: ZipInputStream, dest: File) {
        var entry = zis.nextEntry
        while (entry != null) {
            val file = File(dest, entry.name).normalize()
            check(file.normalize().startsWith(dest)) { "outside" }
            // ok: kotlin-zip-slip
            file.writeBytes(zis.readBytes())
            entry = zis.nextEntry
        }
    }

    fun helperCheck(zis: ZipInputStream, dest: File) {
        var entry = zis.nextEntry
        while (entry != null) {
            val file = File(dest, entry.name)
            zipPathSafety(file, dest)
            // ok: kotlin-zip-slip
            FileOutputStream(file).use { zis.copyTo(it) }
            entry = zis.nextEntry
        }
    }

    fun alsoCheck(entry: ZipEntry, dest: File, data: ByteArray) {
        // ok: kotlin-zip-slip
        File(dest, entry.name).canonicalFile.also { require(it.startsWith(dest.canonicalFile)) }.writeBytes(data)
    }

    fun baseNameOnly(zip: ZipFile, dest: File) {
        for (entry in zip.entries()) {
            val flat = File(entry.name).name
            // ok: kotlin-zip-slip
            File(dest, flat).outputStream().use { zip.getInputStream(entry).copyTo(it) }
            // ok: kotlin-zip-slip
            File(dest, FilenameUtils.getName(entry.name)).writeBytes(zip.getInputStream(entry).readBytes())
            // ok: kotlin-zip-slip
            File(dest, entry.name.substringAfterLast('/')).writeBytes(ByteArray(0))
        }
    }

    fun fixedName(zip: ZipFile, dest: File) {
        for (entry in zip.entries()) {
            if (entry.name != "manifest.json") continue
            // ok: kotlin-zip-slip
            File(dest, "manifest.json").writeBytes(zip.getInputStream(entry).readBytes())
        }
    }

    fun generatedName(zis: ZipInputStream, dest: File) {
        var entry = zis.nextEntry
        var index = 0
        while (entry != null) {
            // ok: kotlin-zip-slip
            File(dest, "part-${index++}.bin").outputStream().use { zis.copyTo(it) }
            entry = zis.nextEntry
        }
    }

    fun notAnArchive(items: List<Item>, dest: File) {
        items.forEach { item ->
            // ok: kotlin-zip-slip
            File(dest, item.name).mkdirs()
        }
        items.forEach {
            // ok: kotlin-zip-slip
            File(dest, it.name).mkdirs()
        }
    }

    fun writingAZip(zos: java.util.zip.ZipOutputStream, files: List<File>) {
        for (f in files) {
            // ok: kotlin-zip-slip
            zos.putNextEntry(ZipEntry(f.name))
        }
    }

    private fun zipPathSafety(file: File, dir: File) {
        if (!file.canonicalPath.startsWith(dir.canonicalPath + File.separator)) throw SecurityException()
    }
}

class Item(val name: String)

// --- Adversarial cases ---

fun extraResolverByName(zip: ZipInputStream, targetDir: Path) {
    var entry = zip.nextEntry
    while (entry != null) {
        val target = PathSafety.resolveEntry(targetDir, entry.name)
        // ok: kotlin-zip-slip
        Files.copy(zip, target)
        entry = zip.nextEntry
    }
}

fun extraResolveSafely(zip: ZipInputStream, targetDir: File) {
    var entry = zip.nextEntry
    while (entry != null) {
        val target = resolveSafely(targetDir, entry.name)
        // ok: kotlin-zip-slip
        FileOutputStream(target).use { zip.copyTo(it) }
        entry = zip.nextEntry
    }
}

fun extraPlainResolve(zip: ZipInputStream, targetDir: Path) {
    var entry = zip.nextEntry
    while (entry != null) {
        val target = targetDir.resolve(entry.name)
        // ruleid: kotlin-zip-slip
        Files.copy(zip, target)
        entry = zip.nextEntry
    }
}

fun extraSequence(zipFile: ZipFile, targetDir: File) {
    for (entry in zipFile.entries()) {
        val out = File(targetDir, entry.name)
        // ruleid: kotlin-zip-slip
        out.outputStream().use { zipFile.getInputStream(entry).copyTo(it) }
    }
}

fun extraPrefixWithSeparator(zipFile: ZipFile, targetDir: File) {
    for (entry in zipFile.entries()) {
        val out = File(targetDir, entry.name)
        if (!out.canonicalPath.startsWith(targetDir.canonicalPath + File.separator)) throw SecurityException("zip slip")
        // ok: kotlin-zip-slip
        out.outputStream().use { zipFile.getInputStream(entry).copyTo(it) }
    }
}

// --- Flows that cross a function or a class (cross-file analysis) ---
class CrossFunctionExtractor {
    // The entry name is handed to another method and to a top-level function.
    fun extractAll(zip: File, dest: File) {
        ZipInputStream(zip.inputStream()).use { zis ->
            var entry = zis.nextEntry
            while (entry != null) {
                writeEntry(zis, dest, entry.name)
                writeEntryTopLevel(zis, dest, entry.name)
                writeFlat(zis, dest, entry.name)
                entry = zis.nextEntry
            }
        }
    }

    private fun writeEntry(input: InputStream, dest: File, name: String) {
        val file = File(dest, name)
        // ruleid: kotlin-zip-slip
        file.outputStream().use { input.copyTo(it) }
    }

    // The called function keeps the file name only.
    private fun writeFlat(input: InputStream, dest: File, name: String) {
        val file = File(dest, File(name).name)
        // ok: kotlin-zip-slip
        file.outputStream().use { input.copyTo(it) }
    }
}

fun writeEntryTopLevel(input: InputStream, dest: File, name: String) {
    val file = File(dest, name)
    // ruleid: kotlin-zip-slip
    file.outputStream().use { input.copyTo(it) }
}

// --- A path built with Paths.get from the entry name of a jar ---
class JavadocUnpacker(private val unpackDir: Path) {
    fun unpack(jarPath: String) =
        JarFile(jarPath).use { jarFile ->
            jarFile.entries().asSequence().forEach { file ->
                val path = Paths.get(unpackDir.toString() + "/" + file.name)
                // ruleid: kotlin-zip-slip
                jarFile.getInputStream(file).copyTo(path.outputStream())
            }
        }

    fun unpackNamesOnly(jarPath: String) =
        JarFile(jarPath).use { jarFile ->
            jarFile.entries().asSequence().forEach { file ->
                val path = Paths.get(unpackDir.toString(), File(file.name).name)
                // ok: kotlin-zip-slip
                jarFile.getInputStream(file).copyTo(path.outputStream())
            }
        }
}
