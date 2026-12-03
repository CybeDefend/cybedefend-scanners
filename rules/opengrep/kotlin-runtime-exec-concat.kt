// Annotated test file for kotlin-runtime-exec-concat. Deliberately vulnerable: do not run.
package com.example.cmd

const val TOOL = "/usr/bin/convert"

class Shell {
    fun template(host: String) {
        // ruleid: kotlin-runtime-exec-concat
        Runtime.getRuntime().exec("ping -c 1 $host")
    }

    fun braces(user: User) {
        // ruleid: kotlin-runtime-exec-concat
        Runtime.getRuntime().exec("id ${user.name}")
    }

    fun concat(file: String) {
        // ruleid: kotlin-runtime-exec-concat
        Runtime.getRuntime().exec("gzip " + file)
    }

    fun format(dir: String) {
        // ruleid: kotlin-runtime-exec-concat
        Runtime.getRuntime().exec(String.format("du -sh %s", dir))
    }

    fun shell(path: String) {
        // ruleid: kotlin-runtime-exec-concat
        ProcessBuilder("sh", "-c", "rm -rf $path").start()
    }

    // --- negatives ---

    fun constant() {
        // ok: kotlin-runtime-exec-concat
        Runtime.getRuntime().exec("uptime")
    }

    fun args(host: String) {
        // ok: kotlin-runtime-exec-concat
        Runtime.getRuntime().exec(arrayOf("ping", "-c", "1", host))
    }

    fun escapedDollar() {
        // ok: kotlin-runtime-exec-concat
        Runtime.getRuntime().exec("echo \$HOME")
    }

    fun builder(file: String) {
        // ok: kotlin-runtime-exec-concat
        ProcessBuilder("gzip", "--", file).start()
    }

    fun shellPositional(path: String) {
        // ok: kotlin-runtime-exec-concat
        ProcessBuilder("sh", "-c", "rm -- \"\$1\"", "sh", path).start()
    }
}

class Round5PingScreen {
    fun run(ip: EditText) {
        val line = "ping " + ip.text.toString()
        // ruleid: kotlin-runtime-exec-concat
        val p = Runtime.getRuntime().exec(line)
        p.waitFor()
    }

    fun template(host: String) {
        val line = "ping -c 1 $host"
        // ruleid: kotlin-runtime-exec-concat
        Runtime.getRuntime().exec(line)
    }

    fun constantLine() {
        val line = "uptime"
        // ok: kotlin-runtime-exec-concat
        Runtime.getRuntime().exec(line)
    }

    fun arrayForm(host: String) {
        val args = arrayOf("ping", "-c", "1", host)
        // ok: kotlin-runtime-exec-concat
        Runtime.getRuntime().exec(args)
    }

    fun parameter(line: String) {
        // ok: kotlin-runtime-exec-concat
        Runtime.getRuntime().exec(line)
    }
}
