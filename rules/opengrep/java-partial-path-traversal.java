// Annotated test file for java-partial-path-traversal. Deliberately vulnerable: do not run.
package com.example.files;

import java.io.File;
import java.io.IOException;
import java.nio.file.Path;
import java.util.zip.ZipEntry;

public class Extractor {

    public File inline(File destination, ZipEntry entry) throws IOException {
        File file = new File(destination, entry.getName());
        // ruleid: java-partial-path-traversal
        if (!file.getCanonicalPath().startsWith(destination.getCanonicalPath())) {
            throw new IOException("outside of the target directory");
        }
        return file;
    }

    public File throughVariables(File destination, String name) throws IOException {
        File file = new File(destination, name);
        String destinationCanonicalPath = destination.getCanonicalPath();
        String fileCanonicalPath = file.getCanonicalPath();
        // ruleid: java-partial-path-traversal
        if (!fileCanonicalPath.startsWith(destinationCanonicalPath)) {
            throw new IOException("outside of the target directory");
        }
        return file;
    }

    public File baseInVariable(File base, String name) throws IOException {
        final String basePath = base.getCanonicalPath();
        File requested = new File(base, name);
        // ruleid: java-partial-path-traversal
        if (requested.getCanonicalPath().startsWith(basePath)) {
            return requested;
        }
        throw new IOException("refused");
    }

    public File targetInVariable(File base, String name) throws IOException {
        String requestedPath = new File(base, name).getAbsolutePath();
        // ruleid: java-partial-path-traversal
        if (!requestedPath.startsWith(base.getAbsolutePath())) {
            throw new IOException("refused");
        }
        return new File(requestedPath);
    }

    // --- negatives ---

    public File withSeparator(File destination, ZipEntry entry) throws IOException {
        File file = new File(destination, entry.getName());
        // ok: java-partial-path-traversal
        if (!file.getCanonicalPath().startsWith(destination.getCanonicalPath() + File.separator)) {
            throw new IOException("outside of the target directory");
        }
        return file;
    }

    public File separatorInVariable(File base, String name) throws IOException {
        final String basePath = base.getCanonicalPath() + File.separator;
        File requested = new File(base, name);
        // ok: java-partial-path-traversal
        if (requested.getCanonicalPath().startsWith(basePath)) {
            return requested;
        }
        throw new IOException("refused");
    }

    public Path pathSegments(Path destination, ZipEntry entry) throws IOException {
        Path target = destination.resolve(entry.getName()).normalize();
        // ok: java-partial-path-traversal
        if (!target.startsWith(destination)) {
            throw new IOException("outside of the target directory");
        }
        return target;
    }

    public File canonicalFilesAsPaths(File destination, String name) throws IOException {
        File file = new File(destination, name);
        // ok: java-partial-path-traversal
        if (!file.getCanonicalFile().toPath().startsWith(destination.getCanonicalFile().toPath())) {
            throw new IOException("outside of the target directory");
        }
        return file;
    }

    public boolean prefixOfConstant(File file) throws IOException {
        // ok: java-partial-path-traversal
        return file.getCanonicalPath().startsWith("/srv/data/");
    }

    public boolean unrelatedStrings(String url, String prefix) {
        // ok: java-partial-path-traversal
        return url.startsWith(prefix);
    }

    public boolean equalPaths(File a, File b) throws IOException {
        // ok: java-partial-path-traversal
        return a.getCanonicalPath().equals(b.getCanonicalPath());
    }
}
