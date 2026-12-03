// Annotated test file for java-world-writable-file. Deliberately vulnerable: do not run.
package com.example.files;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.Set;

public class Permissions {
    public void examples(Path p, File f) throws Exception {
        // ruleid: java-world-writable-file
        Files.setPosixFilePermissions(p, PosixFilePermissions.fromString("rwxrwxrwx"));
        // ruleid: java-world-writable-file
        Files.setPosixFilePermissions(p, PosixFilePermissions.fromString("rw-rw-rw-"));
        Set<PosixFilePermission> perms = new HashSet<>();
        perms.add(PosixFilePermission.OWNER_READ);
        // ruleid: java-world-writable-file
        perms.add(PosixFilePermission.OTHERS_WRITE);
        // ruleid: java-world-writable-file
        Files.setPosixFilePermissions(p, EnumSet.of(PosixFilePermission.OWNER_WRITE, PosixFilePermission.OTHERS_WRITE));
        // ruleid: java-world-writable-file
        f.setWritable(true, false);

        // ok: java-world-writable-file
        Files.setPosixFilePermissions(p, PosixFilePermissions.fromString("rw-r-----"));
        // ok: java-world-writable-file
        Files.setPosixFilePermissions(p, PosixFilePermissions.fromString("rwxr-xr-x"));
        // ok: java-world-writable-file
        f.setWritable(true, true);
        // ok: java-world-writable-file
        boolean bad = Files.getPosixFilePermissions(p).contains(PosixFilePermission.OTHERS_WRITE);
    }
}

// Fully qualified names.
class FullyQualified_java_world_writable_file {
    void permissions(java.io.File f) throws Exception {
        // ruleid: java-world-writable-file
        f.setWritable(true, false);
        // ruleid: java-world-writable-file
        java.nio.file.Files.setPosixFilePermissions(f.toPath(), java.nio.file.attribute.PosixFilePermissions.fromString("rwxrwxrwx"));
        // ok: java-world-writable-file
        f.setWritable(true, true);
        // ok: java-world-writable-file
        java.nio.file.Files.setPosixFilePermissions(f.toPath(), java.nio.file.attribute.PosixFilePermissions.fromString("rw-r-----"));
    }
}
