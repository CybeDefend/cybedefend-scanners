// Annotated test file for java-ssh-insecure-host-key. Deliberately vulnerable: do not run.
package com.example.ssh;

import com.jcraft.jsch.JSch;
import com.jcraft.jsch.Session;
import java.util.Properties;
import net.schmizz.sshj.SSHClient;
import net.schmizz.sshj.transport.verification.PromiscuousVerifier;
import org.apache.sshd.client.SshClient;
import org.apache.sshd.client.keyverifier.AcceptAllServerKeyVerifier;
import org.apache.sshd.client.keyverifier.KnownHostsServerKeyVerifier;

public class Deployer {
    public void jsch(String host) throws Exception {
        JSch jsch = new JSch();
        Session session = jsch.getSession("deploy", host, 22);
        // ruleid: java-ssh-insecure-host-key
        session.setConfig("StrictHostKeyChecking", "no");
        Properties config = new Properties();
        // ruleid: java-ssh-insecure-host-key
        config.put("StrictHostKeyChecking", "no");
        session.setConfig(config);
        // ruleid: java-ssh-insecure-host-key
        JSch.setConfig("StrictHostKeyChecking", "no");
        session.connect();
    }

    public void jschSafe(String host) throws Exception {
        JSch jsch = new JSch();
        jsch.setKnownHosts("/etc/app/known_hosts");
        Session session = jsch.getSession("deploy", host, 22);
        // ok: java-ssh-insecure-host-key
        session.setConfig("StrictHostKeyChecking", "yes");
        // ok: java-ssh-insecure-host-key
        session.setConfig("PreferredAuthentications", "publickey");
        session.connect();
    }

    public void sshj(String host) throws Exception {
        SSHClient ssh = new SSHClient();
        // ruleid: java-ssh-insecure-host-key
        ssh.addHostKeyVerifier(new PromiscuousVerifier());
        // ruleid: java-ssh-insecure-host-key
        ssh.addHostKeyVerifier((h, p, k) -> true);
        ssh.connect(host);
    }

    public void sshjSafe(String host) throws Exception {
        SSHClient ssh = new SSHClient();
        ssh.loadKnownHosts();
        // ok: java-ssh-insecure-host-key
        ssh.addHostKeyVerifier("SHA256:abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG");
        ssh.connect(host);
    }

    public void mina() {
        SshClient client = SshClient.setUpDefaultClient();
        // ruleid: java-ssh-insecure-host-key
        client.setServerKeyVerifier(AcceptAllServerKeyVerifier.INSTANCE);
        // ok: java-ssh-insecure-host-key
        client.setServerKeyVerifier(new KnownHostsServerKeyVerifier(null, java.nio.file.Paths.get("known_hosts")));
        client.start();
    }
}

// Adversarial cases (fully qualified names, look-alikes, safe twins).
class Round5_java_ssh_insecure_host_key {
    void clients(java.util.Properties cfg, net.schmizz.sshj.SSHClient client) {
        // ruleid: java-ssh-insecure-host-key
        cfg.put("StrictHostKeyChecking", "no");
        // ruleid: java-ssh-insecure-host-key
        client.addHostKeyVerifier(new net.schmizz.sshj.transport.verification.PromiscuousVerifier());
        // ok: java-ssh-insecure-host-key
        cfg.put("StrictHostKeyChecking", "yes");
    }
}
