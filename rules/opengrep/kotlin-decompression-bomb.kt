// Annotated test file for kotlin-decompression-bomb. Deliberately vulnerable: do not run.
package sample

import com.google.common.io.ByteStreams
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.nio.file.Files
import java.nio.file.Path
import java.util.zip.GZIPInputStream
import java.util.zip.InflaterInputStream
import java.util.zip.ZipFile
import java.util.zip.ZipInputStream
import org.apache.commons.io.IOUtils
import org.apache.commons.io.input.BoundedInputStream
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.multipart.MultipartFile

const val MAX = 10 * 1024 * 1024

class Decompress {
    @PostMapping("/gz")
    fun upload(@RequestBody body: ByteArray): Int {
        // ruleid: kotlin-decompression-bomb
        val data = GZIPInputStream(body.inputStream()).readBytes()
        return data.size
    }

    fun text(input: InputStream): String {
        // ruleid: kotlin-decompression-bomb
        return GZIPInputStream(input).bufferedReader().readText()
    }

    fun useIt(file: MultipartFile): ByteArray {
        // ruleid: kotlin-decompression-bomb
        return InflaterInputStream(file.inputStream).use { it.readBytes() }
    }

    fun useNamed(input: InputStream, out: OutputStream) {
        GZIPInputStream(input).use { gz ->
            // ruleid: kotlin-decompression-bomb
            gz.copyTo(out)
        }
    }

    fun variable(input: InputStream): ByteArray {
        val gz = GZIPInputStream(input.buffered())
        // ruleid: kotlin-decompression-bomb
        return IOUtils.toByteArray(gz)
    }

    fun conditional(input: InputStream, gzip: Boolean): ByteArray {
        val decoded = if (gzip) GZIPInputStream(input) else input
        // ruleid: kotlin-decompression-bomb
        return decoded.readAllBytes()
    }

    fun unzipAll(file: MultipartFile, dir: Path) {
        ZipInputStream(file.inputStream).use { zis ->
            var entry = zis.nextEntry
            while (entry != null) {
                // ruleid: kotlin-decompression-bomb
                Files.copy(zis, dir.resolve(entry.name))
                entry = zis.nextEntry
            }
        }
    }

    fun zipFileEntries(path: File): List<ByteArray> =
        ZipFile(path).use { zf ->
            // ruleid: kotlin-decompression-bomb
            zf.entries().toList().map { e -> zf.getInputStream(e).readBytes() }
        }

    fun readN(input: InputStream): ByteArray {
        GZIPInputStream(input).use { gz ->
            // ok: kotlin-decompression-bomb
            val data = gz.readNBytes(MAX)
            require(gz.read() == -1) { "too large" }
            return data
        }
    }

    fun bounded(input: InputStream): ByteArray {
        val limited = BoundedInputStream(GZIPInputStream(input), MAX.toLong())
        // ok: kotlin-decompression-bomb
        return limited.readBytes()
    }

    fun guavaLimit(input: InputStream): ByteArray {
        val limited = ByteStreams.limit(GZIPInputStream(input), MAX.toLong())
        // ok: kotlin-decompression-bomb
        return limited.readBytes()
    }

    fun sizeChecked(file: MultipartFile, dir: Path) {
        ZipInputStream(file.inputStream).use { zis ->
            var entry = zis.nextEntry
            while (entry != null) {
                if (entry.size < 0 || entry.size > MAX) throw IllegalArgumentException("entry too large")
                // ok: kotlin-decompression-bomb
                Files.copy(zis, dir.resolve(entry.name))
                entry = zis.nextEntry
            }
        }
    }

    fun bundled(): String {
        // ok: kotlin-decompression-bomb
        return GZIPInputStream(Decompress::class.java.getResourceAsStream("/data.gz")).use { it.bufferedReader().readText() }
    }

    fun plain(input: InputStream): ByteArray {
        // ok: kotlin-decompression-bomb
        return input.readBytes()
    }

    fun plainFile(src: File, dst: File) {
        // ok: kotlin-decompression-bomb
        src.copyTo(dst)
    }

    fun parsed(input: InputStream, mapper: com.fasterxml.jackson.databind.ObjectMapper): Any =
        // A streaming parser is not reported by this rule.
        // ok: kotlin-decompression-bomb
        GZIPInputStream(input).use { gz -> mapper.readTree(gz) }
}

fun otherReceiverInsideUse(input: InputStream, other: InputStream): ByteArray =
    GZIPInputStream(input).use { gz ->
        // Another stream read inside the lambda is not the decompressor.
        // ok: kotlin-decompression-bomb
        other.readBytes()
    }
