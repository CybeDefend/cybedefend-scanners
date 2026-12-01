// Annotated test file for java-path-traversal. Deliberately vulnerable: do not run.
package com.example.files;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import javax.servlet.http.HttpServletRequest;
import org.apache.commons.io.FilenameUtils;
import org.springframework.core.io.FileSystemResource;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.multipart.MultipartFile;

public class FileController {
    private static final String BASE = "/var/app/files";
    private final Path root = Paths.get(BASE);

    @GetMapping("/download")
    public byte[] download(@RequestParam String name) throws IOException {
        // ruleid: java-path-traversal
        return Files.readAllBytes(Paths.get(BASE, name));
    }

    @GetMapping("/files/{name}")
    public FileInputStream open(@PathVariable("name") String name) throws IOException {
        // ruleid: java-path-traversal
        return new FileInputStream(BASE + "/" + name);
    }

    public File child(HttpServletRequest request) {
        String report = request.getParameter("report");
        // ruleid: java-path-traversal
        return new File(new File(BASE), report);
    }

    public void upload(@RequestParam("file") MultipartFile file) throws IOException {
        // ruleid: java-path-traversal
        Path target = root.resolve(file.getOriginalFilename());
        file.transferTo(target);
    }

    public FileSystemResource resource(@RequestParam String path) {
        // ruleid: java-path-traversal
        return new FileSystemResource(path);
    }

    public void write(@RequestParam String log) throws IOException {
        // ruleid: java-path-traversal
        try (FileOutputStream out = new FileOutputStream("/tmp/" + log, true)) {
            out.write(1);
        }
    }

    // --- negatives ---

    public byte[] nameOnly(@RequestParam String name) throws IOException {
        String safe = FilenameUtils.getName(name);
        // ok: java-path-traversal
        return Files.readAllBytes(Paths.get(BASE, safe));
    }

    public byte[] fileName(@RequestParam String name) throws IOException {
        Path safe = Paths.get(name).getFileName();
        // ok: java-path-traversal
        return Files.readAllBytes(root.resolve(safe));
    }

    public byte[] checked(@RequestParam String name) throws IOException {
        // ok: java-path-traversal
        Path p = root.resolve(name).normalize();
        if (!p.startsWith(root)) {
            throw new SecurityException("outside base");
        }
        return Files.readAllBytes(p);
    }

    public byte[] numericId(@RequestParam String id) throws IOException {
        long n = Long.parseLong(id);
        // ok: java-path-traversal
        return Files.readAllBytes(Paths.get(BASE, n + ".pdf"));
    }

    public File fromConfig(String configuredDir) {
        // ok: java-path-traversal
        return new File(configuredDir, "app.log");
    }

    public String displayName(@RequestParam String upload) {
        // ok: java-path-traversal
        return new File(upload).getName();
    }
    public File allowListed(HttpServletRequest request) throws Exception {
        // ok: java-path-traversal
        return SecurityUtil.checkFileAllowList(new File(request.getPathInfo()));
    }

}
