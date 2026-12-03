// Annotated test file for kotlin-ssh-insecure-host-key. Deliberately vulnerable: do not run.
package com.example.ssh

import com.jcraft.jsch.JSch
import java.util.Properties
import net.schmizz.sshj.SSHClient
import net.schmizz.sshj.transport.verification.PromiscuousVerifier
import org.apache.sshd.client.SshClient
import org.apache.sshd.client.keyverifier.AcceptAllServerKeyVerifier

class Deployer {
    fun jsch(host: String) {
        val session = JSch().getSession("deploy", host, 22)
        // ruleid: kotlin-ssh-insecure-host-key
        session.setConfig("StrictHostKeyChecking", "no")
        val config = Properties()
        // ruleid: kotlin-ssh-insecure-host-key
        config["StrictHostKeyChecking"] = "no"
        // ruleid: kotlin-ssh-insecure-host-key
        config.put("StrictHostKeyChecking", "no")
        session.setConfig(config)
        session.connect()
    }

    fun jschSafe(host: String) {
        val jsch = JSch()
        jsch.setKnownHosts("/etc/app/known_hosts")
        val session = jsch.getSession("deploy", host, 22)
        // ok: kotlin-ssh-insecure-host-key
        session.setConfig("StrictHostKeyChecking", "yes")
        session.connect()
    }

    fun sshj(host: String) {
        val ssh = SSHClient()
        // ruleid: kotlin-ssh-insecure-host-key
        ssh.addHostKeyVerifier(PromiscuousVerifier())
        // ruleid: kotlin-ssh-insecure-host-key
        ssh.addHostKeyVerifier { _, _, _ -> true }
        ssh.connect(host)
    }

    fun sshjSafe(host: String) {
        val ssh = SSHClient()
        ssh.loadKnownHosts()
        // ok: kotlin-ssh-insecure-host-key
        ssh.addHostKeyVerifier("SHA256:abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG")
        ssh.connect(host)
    }

    fun mina() {
        val client = SshClient.setUpDefaultClient()
        // ruleid: kotlin-ssh-insecure-host-key
        client.serverKeyVerifier = AcceptAllServerKeyVerifier.INSTANCE
        // ruleid: kotlin-ssh-insecure-host-key
        client.setServerKeyVerifier(AcceptAllServerKeyVerifier.INSTANCE)
        client.start()
    }
}

// --- Adversarial cases ---
object Round5Ssh {
    fun strict(session: Session) {
        // ok: kotlin-ssh-insecure-host-key
        session.setConfig("StrictHostKeyChecking", "yes")
    }

    fun knownHosts(ssh: SSHClient) {
        // ok: kotlin-ssh-insecure-host-key
        ssh.loadKnownHosts()
        // ok: kotlin-ssh-insecure-host-key
        ssh.addHostKeyVerifier("SHA256:abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG")
    }

    fun properties() {
        val config = Properties()
        // ruleid: kotlin-ssh-insecure-host-key
        config["StrictHostKeyChecking"] = "no"
    }
}
