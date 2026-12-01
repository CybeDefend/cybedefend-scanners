// Annotated test file for java-command-injection. Deliberately vulnerable: do not run.
package com.example.cmd;

import java.io.IOException;
import java.util.Arrays;
import java.util.List;
import javax.servlet.http.HttpServletRequest;
import org.apache.commons.exec.CommandLine;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ToolsController {

    @GetMapping("/ping")
    public void ping(@RequestParam String host) throws IOException {
        // ruleid: java-command-injection
        Runtime.getRuntime().exec("ping -c 1 " + host);
    }

    @GetMapping("/dig")
    public void dig(@RequestParam("domain") String domain) throws IOException {
        String cmd = String.format("dig %s", domain);
        Runtime rt = Runtime.getRuntime();
        // ruleid: java-command-injection
        rt.exec(cmd);
    }

    @GetMapping("/sh")
    public void shell(@RequestParam String file) throws IOException {
        // ruleid: java-command-injection
        new ProcessBuilder("/bin/sh", "-c", "cat " + file).start();
    }

    public void shellArray(HttpServletRequest req) throws IOException {
        String dir = req.getParameter("dir");
        // ruleid: java-command-injection
        Runtime.getRuntime().exec(new String[] {"bash", "-c", "ls " + dir});
    }

    public void windows(@RequestParam String name) throws IOException {
        // ruleid: java-command-injection
        ProcessBuilder pb = new ProcessBuilder(Arrays.asList("cmd.exe", "/c", "type " + name));
        pb.start();
    }

    public void program(@RequestParam String tool) throws IOException {
        // ruleid: java-command-injection
        new ProcessBuilder(tool, "--version").start();
    }

    public void commonsExec(@RequestParam String args) {
        // ruleid: java-command-injection
        CommandLine cl = CommandLine.parse("convert " + args);
    }

    public void viaBuilder(@RequestParam String target) throws IOException {
        StringBuilder sb = new StringBuilder("nslookup ");
        sb.append(target);
        // ruleid: java-command-injection
        Runtime.getRuntime().exec(sb.toString());
    }

    // --- negatives ---

    public void argArray(@RequestParam String host) throws IOException {
        // ok: java-command-injection
        Runtime.getRuntime().exec(new String[] {"ping", "-c", "1", host});
    }

    public void argArrayVariable(@RequestParam String host) throws IOException {
        String[] cmd = {"ping", "-c", "1", host};
        // ok: java-command-injection
        Runtime.getRuntime().exec(cmd);
    }

    public void separateArgs(@RequestParam String file) throws IOException {
        // ok: java-command-injection
        new ProcessBuilder("convert", "--", file, "out.png").start();
    }

    public void listArgs(@RequestParam String file) throws IOException {
        List<String> args = List.of("wc", "-l", file);
        // ok: java-command-injection
        new ProcessBuilder(args).start();
    }

    public void numeric(@RequestParam String count) throws IOException {
        int n = Integer.parseInt(count);
        // ok: java-command-injection
        Runtime.getRuntime().exec("ping -c " + n + " localhost");
    }

    public void constant() throws IOException {
        // ok: java-command-injection
        Runtime.getRuntime().exec("uptime");
    }

    public void notRequest(String configuredBinary) throws IOException {
        // ok: java-command-injection
        Runtime.getRuntime().exec(configuredBinary + " --check");
    }

    public void shellConstantScript(@RequestParam String name) throws IOException {
        // ok: java-command-injection
        new ProcessBuilder("sh", "-c", "echo \"$1\"", "sh", name).start();
    }
}
