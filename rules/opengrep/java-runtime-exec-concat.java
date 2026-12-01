// Annotated test file for java-runtime-exec-concat. Deliberately vulnerable: do not run.
import java.io.IOException;
import java.util.Arrays;
import java.util.List;

public class RuntimeExecSample {
    private static final String TOOL = "/usr/bin/convert";

    public Process ping(String host) throws IOException {
        // ruleid: java-runtime-exec-concat
        return Runtime.getRuntime().exec("ping -c 1 " + host);
    }

    public Process archive(String name) throws IOException {
        Runtime rt = Runtime.getRuntime();
        // ruleid: java-runtime-exec-concat
        return rt.exec(String.format("tar czf %s.tgz %s", name, name));
    }

    public Process textBlock(String user) throws IOException {
        // ruleid: java-runtime-exec-concat
        return Runtime.getRuntime().exec("id %s".formatted(user));
    }

    public Process shellBuilder(String file) throws IOException {
        // ruleid: java-runtime-exec-concat
        return new ProcessBuilder("/bin/sh", "-c", "gzip " + file).start();
    }

    public Process shellArray(String dir) throws IOException {
        // ruleid: java-runtime-exec-concat
        return Runtime.getRuntime().exec(new String[] {"bash", "-c", "du -sh " + dir});
    }

    public Process windowsShell(String path) throws IOException {
        // ruleid: java-runtime-exec-concat
        return new ProcessBuilder(Arrays.asList("cmd.exe", "/c", "dir " + path)).start();
    }

    public Process withEnv(String target, String[] env) throws IOException {
        // ruleid: java-runtime-exec-concat
        return Runtime.getRuntime().exec("nslookup " + target, env);
    }

    // --- negatives ---

    public Process pingArgs(String host) throws IOException {
        // ok: java-runtime-exec-concat
        return Runtime.getRuntime().exec(new String[] {"ping", "-c", "1", host});
    }

    public Process constant() throws IOException {
        // ok: java-runtime-exec-concat
        return Runtime.getRuntime().exec("ls -l /tmp");
    }

    public Process literalConcat() throws IOException {
        // ok: java-runtime-exec-concat
        return Runtime.getRuntime().exec("ls -l " + "/var/log");
    }

    public Process constantConcat() throws IOException {
        // ok: java-runtime-exec-concat
        return Runtime.getRuntime().exec(TOOL + " -version");
    }

    public Process separateArgs(String file) throws IOException {
        // ok: java-runtime-exec-concat
        return new ProcessBuilder("gzip", "--", file).start();
    }

    public Process shellConstantScript(String file) throws IOException {
        // ok: java-runtime-exec-concat
        return new ProcessBuilder("sh", "-c", "gzip -- \"$1\"", "sh", file).start();
    }

    public Process listArgs(String file) throws IOException {
        List<String> cmd = List.of("wc", "-l", file);
        // ok: java-runtime-exec-concat
        return new ProcessBuilder(cmd).start();
    }

    public void unrelated(Executor executor, String job) {
        // ok: java-runtime-exec-concat
        executor.exec("job-" + job);
    }

    public Process argWithConcat(String host, String domain) throws IOException {
        // ok: java-runtime-exec-concat
        return Runtime.getRuntime().exec(new String[] {"ping", "-c", "1", host + "." + domain});
    }

}
