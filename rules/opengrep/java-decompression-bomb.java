// Annotated test file for java-decompression-bomb. Deliberately vulnerable: do not run.
package sample;

import com.google.common.io.ByteStreams;
import java.io.BufferedInputStream;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Enumeration;
import java.util.zip.GZIPInputStream;
import java.util.zip.InflaterInputStream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipInputStream;
import org.apache.commons.compress.compressors.gzip.GzipCompressorInputStream;
import org.apache.commons.io.IOUtils;
import org.apache.commons.io.input.BoundedInputStream;
import org.springframework.util.StreamUtils;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.multipart.MultipartFile;

public class Decompress {
    private static final int MAX = 10 * 1024 * 1024;

    @PostMapping("/gz")
    public int upload(@RequestBody byte[] body) throws Exception {
        GZIPInputStream gz = new GZIPInputStream(new ByteArrayInputStream(body));
        // ruleid: java-decompression-bomb
        byte[] data = gz.readAllBytes();
        return data.length;
    }

    public byte[] inline(InputStream in) throws Exception {
        // ruleid: java-decompression-bomb
        return new GZIPInputStream(in).readAllBytes();
    }

    public void tryWithResources(MultipartFile file, OutputStream out) throws Exception {
        try (InputStream in = new InflaterInputStream(file.getInputStream())) {
            // ruleid: java-decompression-bomb
            in.transferTo(out);
        }
    }

    public String wrapped(InputStream raw) throws Exception {
        InputStream in = new BufferedInputStream(new GZIPInputStream(raw));
        // ruleid: java-decompression-bomb
        return IOUtils.toString(in, "UTF-8");
    }

    public byte[] reassigned(InputStream in, boolean gzip) throws Exception {
        InputStream decoded = gzip ? new GZIPInputStream(in) : in;
        // ruleid: java-decompression-bomb
        return ByteStreams.toByteArray(decoded);
    }

    public byte[] commonsCompress(InputStream in) throws Exception {
        GzipCompressorInputStream gz = new GzipCompressorInputStream(in);
        // ruleid: java-decompression-bomb
        return StreamUtils.copyToByteArray(gz);
    }

    public void unzipAll(MultipartFile file, Path dir) throws Exception {
        try (ZipInputStream zis = new ZipInputStream(file.getInputStream())) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                // ruleid: java-decompression-bomb
                Files.copy(zis, dir.resolve(entry.getName()));
            }
        }
    }

    public void zipFileEntries(ZipFile zf, OutputStream out) throws Exception {
        Enumeration<? extends ZipEntry> entries = zf.entries();
        while (entries.hasMoreElements()) {
            ZipEntry e = entries.nextElement();
            InputStream is = zf.getInputStream(e);
            // ruleid: java-decompression-bomb
            IOUtils.copy(is, out);
        }
    }

    public byte[] readN(InputStream in) throws Exception {
        GZIPInputStream gz = new GZIPInputStream(in);
        // ok: java-decompression-bomb
        byte[] data = gz.readNBytes(MAX);
        if (gz.read() != -1) {
            throw new IllegalArgumentException("too large");
        }
        return data;
    }

    public byte[] bounded(InputStream in) throws Exception {
        InputStream limited = new BoundedInputStream(new GZIPInputStream(in), MAX);
        // ok: java-decompression-bomb
        return limited.readAllBytes();
    }

    public byte[] guavaLimit(InputStream in) throws Exception {
        InputStream limited = ByteStreams.limit(new GZIPInputStream(in), MAX);
        // ok: java-decompression-bomb
        return ByteStreams.toByteArray(limited);
    }

    public byte[] boundedToByteArray(InputStream in) throws Exception {
        GZIPInputStream gz = new GZIPInputStream(in);
        // A size argument bounds the copy.
        // ok: java-decompression-bomb
        return IOUtils.toByteArray(gz, MAX);
    }

    public void sizeChecked(ZipFile zf, ZipEntry e, OutputStream out) throws Exception {
        if (e.getSize() > MAX) {
            throw new IllegalArgumentException("entry too large");
        }
        InputStream is = zf.getInputStream(e);
        // ok: java-decompression-bomb
        is.transferTo(out);
    }

    public byte[] bundled() throws Exception {
        try (InputStream in = new GZIPInputStream(Decompress.class.getResourceAsStream("/data.gz"))) {
            // ok: java-decompression-bomb
            return in.readAllBytes();
        }
    }

    public byte[] plain(InputStream in) throws Exception {
        // ok: java-decompression-bomb
        return in.readAllBytes();
    }

    public void plainFile(Path p, OutputStream out) throws Exception {
        InputStream in = Files.newInputStream(p);
        // ok: java-decompression-bomb
        in.transferTo(out);
    }

    public void loopChecked(MultipartFile file, Path dir) throws Exception {
        try (ZipInputStream zis = new ZipInputStream(file.getInputStream())) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                long size = entry.getSize();
                if (size < 0 || size > MAX) {
                    throw new IllegalArgumentException("entry too large");
                }
                // ok: java-decompression-bomb
                Files.copy(zis, dir.resolve(entry.getName()));
            }
        }
    }
}

// Adversarial cases (fully qualified names, look-alikes, safe twins).
class Round5_java_decompression_bomb {

    int read(javax.servlet.http.HttpServletRequest req) throws Exception {
        java.util.zip.GZIPInputStream gz = new java.util.zip.GZIPInputStream(req.getInputStream());
        // ruleid: java-decompression-bomb
        byte[] all = gz.readAllBytes();
        return all.length;
    }

    int bounded(javax.servlet.http.HttpServletRequest req) throws Exception {
        java.util.zip.GZIPInputStream gz = new java.util.zip.GZIPInputStream(req.getInputStream());
        // ok: java-decompression-bomb
        byte[] limited = gz.readNBytes(1024 * 1024);
        return limited.length;
    }
}
