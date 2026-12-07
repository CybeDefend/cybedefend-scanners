// Annotated test file for kotlin-partial-path-traversal. Deliberately vulnerable: do not run.
package com.example.files

import java.io.File
import java.io.IOException
import java.nio.file.Path
import java.util.zip.ZipEntry

class Extractor {

    fun inline(destination: File, entry: ZipEntry): File {
        val file = File(destination, entry.name)
        // ruleid: kotlin-partial-path-traversal
        if (!file.canonicalPath.startsWith(destination.canonicalPath)) {
            throw IOException("outside of the target directory")
        }
        return file
    }

    fun throughVariables(destination: File, name: String): File {
        val file = File(destination, name)
        val destinationCanonicalPath = destination.canonicalPath
        val fileCanonicalPath = file.canonicalPath
        // ruleid: kotlin-partial-path-traversal
        if (!fileCanonicalPath.startsWith(destinationCanonicalPath)) {
            throw IOException("outside of the target directory")
        }
        return file
    }

    fun baseInVariable(base: File, name: String): File {
        val basePath: String = base.canonicalPath
        val requested = File(base, name)
        // ruleid: kotlin-partial-path-traversal
        if (requested.canonicalPath.startsWith(basePath)) {
            return requested
        }
        throw IOException("refused")
    }

    fun targetInVariable(base: File, name: String): File {
        val requestedPath = File(base, name).absolutePath
        // ruleid: kotlin-partial-path-traversal
        if (!requestedPath.startsWith(base.absolutePath)) {
            throw IOException("refused")
        }
        return File(requestedPath)
    }

    fun javaGetters(base: File, name: String): File {
        val requested = File(base, name)
        // ruleid: kotlin-partial-path-traversal
        require(requested.getCanonicalPath().startsWith(base.getCanonicalPath())) { "refused" }
        return requested
    }

    fun mixedGetterAndProperty(base: File, name: String): File {
        val requested = File(base, name)
        // ruleid: kotlin-partial-path-traversal
        check(requested.canonicalPath.startsWith(base.getAbsolutePath()))
        return requested
    }

    fun expressionBody(base: File, name: String): Boolean =
        // ruleid: kotlin-partial-path-traversal
        File(base, name).canonicalPath.startsWith(base.canonicalPath)

    fun insideLambda(base: File, names: List<String>): List<File> =
        names.map { File(base, it) }
            // ruleid: kotlin-partial-path-traversal
            .filter { it.canonicalPath.startsWith(base.canonicalPath) }

    // --- negatives ---

    fun withSeparator(destination: File, entry: ZipEntry): File {
        val file = File(destination, entry.name)
        // ok: kotlin-partial-path-traversal
        if (!file.canonicalPath.startsWith(destination.canonicalPath + File.separator)) {
            throw IOException("outside of the target directory")
        }
        return file
    }

    fun separatorInVariable(base: File, name: String): File {
        val basePath = base.canonicalPath + File.separator
        val requested = File(base, name)
        // ok: kotlin-partial-path-traversal
        if (requested.canonicalPath.startsWith(basePath)) {
            return requested
        }
        throw IOException("refused")
    }

    fun separatorInTemplate(base: File, name: String): File {
        val requested = File(base, name)
        // ok: kotlin-partial-path-traversal
        if (requested.canonicalPath.startsWith("${base.canonicalPath}/")) {
            return requested
        }
        throw IOException("refused")
    }

    fun pathSegments(destination: Path, entry: ZipEntry): Path {
        val target = destination.resolve(entry.name).normalize()
        // ok: kotlin-partial-path-traversal
        if (!target.startsWith(destination)) {
            throw IOException("outside of the target directory")
        }
        return target
    }

    fun canonicalFilesAsPaths(destination: File, name: String): File {
        val file = File(destination, name)
        // ok: kotlin-partial-path-traversal
        if (!file.canonicalFile.toPath().startsWith(destination.canonicalFile.toPath())) {
            throw IOException("outside of the target directory")
        }
        return file
    }

    fun kotlinFileStartsWith(destination: File, name: String): File {
        val file = File(destination, name)
        // ok: kotlin-partial-path-traversal
        if (!file.canonicalFile.startsWith(destination.canonicalFile)) {
            throw IOException("outside of the target directory")
        }
        return file
    }

    fun constantPrefix(file: File): Boolean {
        // ok: kotlin-partial-path-traversal
        return file.canonicalPath.startsWith("/proc/")
    }

    fun plainNames(file: File, other: File): Boolean {
        // ok: kotlin-partial-path-traversal
        return file.name.startsWith(other.name)
    }

    fun unrelatedStrings(a: String, b: String): Boolean {
        // ok: kotlin-partial-path-traversal
        return a.startsWith(b)
    }
}

// java.nio paths compared as strings (shape seen in the fix of a real advisory).
class NioExtractor {
    fun validate(toDirectory: Path, name: String): Path {
        val canonicalDirPath = toDirectory.normalize().toString()
        val target = toDirectory.resolve(name)
        // ruleid: kotlin-partial-path-traversal
        if (!target.normalize().toString().startsWith(canonicalDirPath)) {
            throw IOException("Entry $name is outside of the target directory")
        }
        return target
    }

    fun inlineStrings(base: Path, name: String): Boolean =
        // ruleid: kotlin-partial-path-traversal
        base.resolve(name).normalize().toString().startsWith(base.toAbsolutePath().toString())

    fun kotlinPathStrings(base: Path, name: String): Boolean =
        // ruleid: kotlin-partial-path-traversal
        base.resolve(name).absolutePathString().startsWith(base.absolutePathString())

    fun perSegment(base: Path, name: String): Boolean =
        // ok: kotlin-partial-path-traversal
        base.resolve(name).normalize().startsWith(base.normalize())

    fun withSeparator(base: Path, name: String): Boolean {
        val prefix = base.normalize().toString() + File.separator
        // ok: kotlin-partial-path-traversal
        return base.resolve(name).normalize().toString().startsWith(prefix)
    }
}
