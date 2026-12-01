// Annotated test file for java-weak-password-hash. Deliberately vulnerable: do not run.
package com.example.passwords;

import com.google.common.hash.Hashing;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import org.apache.commons.codec.digest.DigestUtils;
import org.springframework.context.annotation.Bean;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.NoOpPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.crypto.password.StandardPasswordEncoder;

public class PasswordHashing {
    public byte[] md(String password) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        // ruleid: java-weak-password-hash
        return md.digest(password.getBytes(StandardCharsets.UTF_8));
    }

    public byte[] sha256(char[] newPassword, byte[] salt) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        md.update(salt);
        // ruleid: java-weak-password-hash
        md.update(new String(newPassword).getBytes(StandardCharsets.UTF_8));
        return md.digest();
    }

    public String commons(User user) {
        // ruleid: java-weak-password-hash
        return DigestUtils.sha1Hex(user.getPassword());
    }

    public String guava(String pwd) {
        // ruleid: java-weak-password-hash
        return Hashing.sha256().hashString(pwd, StandardCharsets.UTF_8).toString();
    }

    @Bean
    public PasswordEncoder noop() {
        // ruleid: java-weak-password-hash
        return NoOpPasswordEncoder.getInstance();
    }

    @Bean
    public PasswordEncoder standard() {
        // ruleid: java-weak-password-hash
        return new StandardPasswordEncoder("pepper");
    }

    // --- negatives ---

    @Bean
    public PasswordEncoder bcrypt() {
        // ok: java-weak-password-hash
        return new BCryptPasswordEncoder(12);
    }

    public String etag(byte[] body) {
        // ok: java-weak-password-hash
        return DigestUtils.md5Hex(body);
    }

    public byte[] checksum(byte[] fileContent) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        // ok: java-weak-password-hash
        return md.digest(fileContent);
    }

    public byte[] resetTokenHash(String passwordResetToken) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        // ok: java-weak-password-hash
        return md.digest(passwordResetToken.getBytes(StandardCharsets.UTF_8));
    }

    public String legacyLogin(String login, String pwd) {
        // ruleid: java-weak-password-hash
        return DigestUtils.md5Hex(login + ":" + pwd);
    }

}
