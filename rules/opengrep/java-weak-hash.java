// Annotated test file for java-weak-hash. Deliberately vulnerable: do not run.
package com.example.hash;

import com.google.common.hash.Hashing;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import org.apache.commons.codec.digest.DigestUtils;

public class Hashes {
    private static final String STRONG = "SHA-256";

    public byte[] md5(byte[] data) throws Exception {
        // ruleid: java-weak-hash
        MessageDigest md = MessageDigest.getInstance("MD5");
        return md.digest(data);
    }

    public byte[] sha1(byte[] data) throws Exception {
        // ruleid: java-weak-hash
        return MessageDigest.getInstance("SHA-1").digest(data);
    }

    public byte[] sha1Provider(byte[] data) throws Exception {
        // ruleid: java-weak-hash
        return java.security.MessageDigest.getInstance("SHA1", "BC").digest(data);
    }

    public String codec(String s) {
        // ruleid: java-weak-hash
        return DigestUtils.md5Hex(s);
    }

    public String codecSha1(byte[] b) {
        // ruleid: java-weak-hash
        return DigestUtils.sha1Hex(b);
    }

    public String spring(byte[] b) {
        // ruleid: java-weak-hash
        return org.springframework.util.DigestUtils.md5DigestAsHex(b);
    }

    public String guava(String s) {
        // ruleid: java-weak-hash
        return Hashing.md5().hashString(s, StandardCharsets.UTF_8).toString();
    }

    public byte[] sha256(byte[] data) throws Exception {
        // ok: java-weak-hash
        return MessageDigest.getInstance("SHA-256").digest(data);
    }

    public byte[] constant(byte[] data) throws Exception {
        // ok: java-weak-hash
        return MessageDigest.getInstance(STRONG).digest(data);
    }

    public String codecSha256(String s) {
        // ok: java-weak-hash
        return DigestUtils.sha256Hex(s);
    }

    public String guavaStrong(String s) {
        // ok: java-weak-hash
        return Hashing.sha256().hashString(s, StandardCharsets.UTF_8).toString();
    }

    public String comment() {
        // MessageDigest.getInstance("MD5") is mentioned in a comment only.
        // ok: java-weak-hash
        return "MD5";
    }
}

// Fully qualified names and provider argument.
class FullyQualified_java_weak_hash {
    void names() throws Exception {
        // ruleid: java-weak-hash
        java.security.MessageDigest a = java.security.MessageDigest.getInstance("SHA1", "SUN");
        // ruleid: java-weak-hash
        java.security.MessageDigest b = java.security.MessageDigest.getInstance("MD5", java.security.Security.getProvider("SUN"));
        // ruleid: java-weak-hash
        java.security.MessageDigest c = org.apache.commons.codec.digest.DigestUtils.getDigest("md5");
        // ok: java-weak-hash
        java.security.MessageDigest d = java.security.MessageDigest.getInstance("SHA-512", "SUN");
        // ok: java-weak-hash
        java.security.MessageDigest e = java.security.MessageDigest.getInstance("SHA-384");
    }
}
