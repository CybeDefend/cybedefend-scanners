// Annotated test file for java-zip-slip. Deliberately vulnerable: do not run.
package com.example.zip;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import org.apache.commons.compress.archivers.tar.TarArchiveEntry;
import org.apache.commons.compress.archivers.tar.TarArchiveInputStream;

public class Extractor {

    public void unzip(InputStream in, File dest) throws IOException {
        try (ZipInputStream zis = new ZipInputStream(in)) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                File out = new File(dest, entry.getName());
                // ruleid: java-zip-slip
                try (FileOutputStream fos = new FileOutputStream(out)) {
                    zis.transferTo(fos);
                }
            }
        }
    }

    public void untar(TarArchiveInputStream tis, Path dest) throws IOException {
        TarArchiveEntry entry;
        while ((entry = tis.getNextTarEntry()) != null) {
            String name = entry.getName();
            Path target = dest.resolve(name);
            if (entry.isDirectory()) {
                // ruleid: java-zip-slip
                Files.createDirectories(target);
            } else {
                // ruleid: java-zip-slip
                Files.copy(tis, target);
            }
        }
    }

    public void concat(ZipInputStream zis, String dest) throws IOException {
        ZipEntry e = zis.getNextEntry();
        // ruleid: java-zip-slip
        FileOutputStream fos = new FileOutputStream(dest + File.separator + e.getName());
        fos.close();
    }

    public void mkdirs(ZipInputStream zis, File dest) throws IOException {
        ZipEntry e = zis.getNextEntry();
        File dir = new File(dest, e.getName());
        // ruleid: java-zip-slip
        dir.mkdirs();
    }

    public void checkAfterWrite(ZipInputStream zis, Path dest) throws IOException {
        ZipEntry e = zis.getNextEntry();
        Path target = dest.resolve(e.getName());
        // ruleid: java-zip-slip
        Files.copy(zis, target);
        if (!target.normalize().startsWith(dest)) {
            throw new IOException("too late");
        }
    }

    // --- negatives ---

    public void checkedCanonical(ZipInputStream zis, File dest) throws IOException {
        ZipEntry entry = zis.getNextEntry();
        File out = new File(dest, entry.getName());
        if (!out.getCanonicalPath().startsWith(dest.getCanonicalPath() + File.separator)) {
            throw new IOException("Entry outside target dir: " + entry.getName());
        }
        // ok: java-zip-slip
        Files.copy(zis, out.toPath());
    }

    public void checkedNormalize(ZipInputStream zis, Path dest) throws IOException {
        ZipEntry entry = zis.getNextEntry();
        Path target = dest.resolve(entry.getName()).normalize();
        if (!target.startsWith(dest)) throw new IOException("bad entry");
        // ok: java-zip-slip
        Files.copy(zis, target);
    }

    public void checkedByHelper(ZipInputStream zis, Path targetPath) throws IOException {
        ZipEntry zipEntry = zis.getNextEntry();
        // ok: java-zip-slip
        Path entryPath = targetPath.resolve(zipEntry.getName());
        checkDirectoryTraversal(targetPath, entryPath);
        if (Files.notExists(entryPath.getParent())) {
            // ok: java-zip-slip
            Files.createDirectories(entryPath.getParent());
        }
        if (zipEntry.isDirectory()) {
            // ok: java-zip-slip
            Files.createDirectory(entryPath);
        } else {
            // ok: java-zip-slip
            Files.copy(zis, entryPath);
        }
    }

    public void rejectDots(ZipInputStream zis, File dest) throws IOException {
        ZipEntry entry = zis.getNextEntry();
        String name = entry.getName();
        if (name.contains("..")) {
            return;
        }
        // ok: java-zip-slip
        Files.copy(zis, new File(dest, name).toPath());
    }

    public void flatten(ZipInputStream zis, Path dest) throws IOException {
        ZipEntry entry = zis.getNextEntry();
        Path fileOnly = Path.of(entry.getName()).getFileName();
        // ok: java-zip-slip
        Files.copy(zis, dest.resolve(fileOnly));
    }

    public void listOnly(ZipInputStream zis) throws IOException {
        ZipEntry entry = zis.getNextEntry();
        // ok: java-zip-slip
        System.out.println("entry " + entry.getName());
    }

    public void writingArchive(java.util.zip.ZipOutputStream zos, Path file, Path source) throws IOException {
        ZipEntry entry = new ZipEntry(source.relativize(file).toString());
        zos.putNextEntry(entry);
        // ok: java-zip-slip
        Files.copy(file, zos);
    }

    private static void checkDirectoryTraversal(Path parent, Path child) {
        if (!child.normalize().startsWith(parent)) {
            throw new IllegalStateException("traversal");
        }
    }
}

// Fully qualified java.util.zip / java.io names.
class Extra_java_zip_slip {
    public void fqn(java.util.zip.ZipInputStream zis, java.io.File dest) throws Exception {
        java.util.zip.ZipEntry entry;
        while ((entry = zis.getNextEntry()) != null) {
            java.io.File out = new java.io.File(dest, entry.getName());
            // ruleid: java-zip-slip
            java.io.OutputStream os = new java.io.FileOutputStream(out);
            zis.transferTo(os);
        }
    }

    public void fqnChecked(java.util.zip.ZipInputStream zis, java.io.File dest) throws Exception {
        java.util.zip.ZipEntry entry;
        while ((entry = zis.getNextEntry()) != null) {
            java.io.File out = new java.io.File(dest, entry.getName());
            if (!out.getCanonicalPath().startsWith(dest.getCanonicalPath() + java.io.File.separator)) {
                throw new java.io.IOException("entry outside of the target directory");
            }
            // ok: java-zip-slip
            java.io.OutputStream os = new java.io.FileOutputStream(out);
            zis.transferTo(os);
        }
    }

    public void fqnNormalized(java.util.zip.ZipInputStream zis, java.nio.file.Path dest) throws Exception {
        java.util.zip.ZipEntry entry;
        while ((entry = zis.getNextEntry()) != null) {
            java.nio.file.Path target = dest.resolve(entry.getName()).normalize();
            if (!target.startsWith(dest)) {
                continue;
            }
            // ok: java-zip-slip
            java.nio.file.Files.copy(zis, target);
        }
    }

    public void fqnUnchecked(java.util.zip.ZipInputStream zis, java.nio.file.Path dest) throws Exception {
        java.util.zip.ZipEntry entry;
        while ((entry = zis.getNextEntry()) != null) {
            java.nio.file.Path target = dest.resolve(entry.getName());
            // ruleid: java-zip-slip
            java.nio.file.Files.copy(zis, target);
        }
    }

    public void confinedByResolver(java.util.zip.ZipInputStream zis, java.nio.file.Path outputPath) throws Exception {
        java.util.zip.ZipEntry entry;
        while ((entry = zis.getNextEntry()) != null) {
            final String fileName = entry.getName();
            final java.nio.file.Path entryPath;
            try {
                entryPath = ArchivePathSafety.resolveEntry(outputPath, fileName);
            } catch (IllegalArgumentException e) {
                continue;
            }
            final java.io.File entryFile = entryPath.toFile();
            // ok: java-zip-slip
            try (java.io.FileOutputStream fos = new java.io.FileOutputStream(entryFile)) {
                zis.transferTo(fos);
            }
        }
    }

    public void confinedByNamedMethod(java.util.zip.ZipInputStream zis, java.io.File dest) throws Exception {
        java.util.zip.ZipEntry entry;
        while ((entry = zis.getNextEntry()) != null) {
            java.io.File out = resolveSafely(dest, entry.getName());
            // ok: java-zip-slip
            java.io.OutputStream os = new java.io.FileOutputStream(out);
            zis.transferTo(os);
        }
    }

    public void plainResolver(java.util.zip.ZipInputStream zis, java.io.File dest) throws Exception {
        java.util.zip.ZipEntry entry;
        while ((entry = zis.getNextEntry()) != null) {
            java.io.File out = Layout.resolveEntry(dest, entry.getName());
            // ruleid: java-zip-slip
            java.io.OutputStream os = new java.io.FileOutputStream(out);
            zis.transferTo(os);
        }
    }
}

// --- Flows across methods (inter-procedural analysis) ---

class HelperUnzip {
    // Paths.get with a single argument
    void extractWithPathsGet(ZipInputStream zis, String dir) throws Exception {
        ZipEntry entry = zis.getNextEntry();
        Path out = Paths.get(dir + "/" + entry.getName());
        // ruleid: java-zip-slip
        Files.copy(zis, out);
        // ok: java-zip-slip
        Files.copy(zis, Paths.get("/srv/extract/fixed.bin"));
        // Known limit: the directory joined to the entry name inside Paths.get
        // is marked too, so a later write under it alone is reported.
        // todook: java-zip-slip
        Files.copy(zis, new File(dir, "manifest.txt").toPath());
    }

    // a helper writes the entry: the finding is reported in the helper
    void extract(ZipInputStream zis, String dir) throws Exception {
        ZipEntry entry = zis.getNextEntry();
        write(zis, new File(dir, entry.getName()));
        writeFlat(zis, new File(dir, new File(entry.getName()).getName()));
    }

    private void write(ZipInputStream zis, File target) throws Exception {
        // ruleid: java-zip-slip
        try (FileOutputStream out = new FileOutputStream(target)) {
            zis.transferTo(out);
        }
    }

    private void writeFlat(ZipInputStream zis, File target) throws Exception {
        // ok: java-zip-slip
        try (FileOutputStream out = new FileOutputStream(target)) {
            zis.transferTo(out);
        }
    }
}

// --- Other archive libraries (junrar, zip4j, commons-compress 7z) ---
class ZipSlipOtherArchives {
    void rar(FileHeader fh, File destination) throws Exception {
        File f = new File(destination, fh.getFileName());
        // ruleid: java-zip-slip
        f.createNewFile();
    }

    void sevenZ(SevenZArchiveEntry entry, File destination) throws Exception {
        File f = new File(destination, entry.getName());
        // ruleid: java-zip-slip
        FileUtils.forceMkdir(f);
    }

    void rarChecked(FileHeader fh, File destination) throws Exception {
        File f = new File(destination, fh.getFileName());
        if (!f.getCanonicalPath().startsWith(destination.getCanonicalPath() + File.separator)) {
            throw new IllegalStateException("outside destination");
        }
        // ok: java-zip-slip
        f.createNewFile();
    }
}
