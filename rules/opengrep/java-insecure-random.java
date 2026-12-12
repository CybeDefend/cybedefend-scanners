// Annotated test file for java-insecure-random. Deliberately vulnerable: do not run.
package com.example.random;

import java.security.SecureRandom;
import java.util.Random;
import java.util.concurrent.ThreadLocalRandom;

public class Tokens {
    private static final Random RANDOM = new Random();
    private static final SecureRandom SECURE = new SecureRandom();
    private static final String CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

    public void assign() {
        // ruleid: java-insecure-random
        long resetToken = new Random().nextLong();
        // ruleid: java-insecure-random
        String sessionId = Long.toHexString(RANDOM.nextLong());
        // ruleid: java-insecure-random
        int otp = 100000 + ThreadLocalRandom.current().nextInt(900000);
        String password;
        // ruleid: java-insecure-random
        password = "p" + Math.random();
    }

    public String generateToken() {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 32; i++) {
            // ruleid: java-insecure-random
            sb.append(CHARS.charAt(RANDOM.nextInt(CHARS.length())));
        }
        return sb.toString();
    }

    // --- negatives ---

    public String generateSecureToken() {
        byte[] b = new byte[32];
        // ok: java-insecure-random
        SECURE.nextBytes(b);
        return java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }

    public int pickColor() {
        // ok: java-insecure-random
        int index = RANDOM.nextInt(10);
        return index;
    }

    public long backoff() {
        // ok: java-insecure-random
        long jitter = ThreadLocalRandom.current().nextLong(100);
        return jitter;
    }

    public void shuffleTokens(java.util.List<String> tokens) {
        // ok: java-insecure-random
        java.util.Collections.shuffle(tokens, new Random(42));
    }
    @SuppressFBWarnings(value = "PREDICTABLE_RANDOM", justification = "dummy value for timing equalisation")
    private static String dummyPassword() {
        // ok: java-insecure-random
        String password = Long.toString(new Random().nextLong());
        return password;
    }

    // --- Value followed to where it is used ---

    public void rememberMeCookie(javax.servlet.http.HttpServletResponse response) {
        float rand = new java.util.Random().nextFloat();
        String key = Float.toString(rand).substring(2);
        // ruleid: java-insecure-random
        javax.servlet.http.Cookie rememberMe = new javax.servlet.http.Cookie("rememberMe", key);
        response.addCookie(rememberMe);
    }

    public void cookieFromMathRandom(javax.servlet.http.HttpServletResponse response) {
        double value = java.lang.Math.random();
        // ruleid: java-insecure-random
        response.addCookie(new Cookie("sid", Double.toString(value).substring(2)));
    }

    public void cookieFromBytes(javax.servlet.http.HttpServletResponse response) {
        byte[] bytes = new byte[16];
        new java.util.Random().nextBytes(bytes);
        String encoded = java.util.Base64.getEncoder().encodeToString(bytes);
        // ruleid: java-insecure-random
        response.addCookie(new Cookie("auth", encoded));
    }

    public void twoHops() {
        int r = new java.util.Random().nextInt();
        String text = Integer.toString(r);
        // ruleid: java-insecure-random
        String csrfToken = text;
    }

    public void secureCookie(javax.servlet.http.HttpServletResponse response) {
        byte[] bytes = new byte[16];
        SECURE.nextBytes(bytes);
        // ok: java-insecure-random
        response.addCookie(new Cookie("auth", java.util.Base64.getEncoder().encodeToString(bytes)));
    }

    public void secureFullyQualified(javax.servlet.http.HttpServletResponse response) throws Exception {
        java.security.SecureRandom sr = java.security.SecureRandom.getInstance("SHA1PRNG");
        // ok: java-insecure-random
        String resetToken = Long.toString(sr.nextLong());
        // ok: java-insecure-random
        response.addCookie(new javax.servlet.http.Cookie("rememberMe", Integer.toString(sr.nextInt())));
    }

    public void unrelatedVariableAfterRandom() {
        int delay = RANDOM.nextInt(50);
        // ok: java-insecure-random
        String token = SECURE.nextLong() + "";
        // ok: java-insecure-random
        String label = "delay-" + delay;
    }
}

// --- Flows across methods (inter-procedural analysis) ---

class RememberMeTokens {
    // a helper typed java.util.Random, given a SecureRandom by its caller
    void secureThroughHelper(javax.servlet.http.HttpServletResponse response) throws Exception {
        java.util.Random numGen = java.security.SecureRandom.getInstance("SHA1PRNG");
        byte[] randomBytes = new byte[40];
        fill(numGen, randomBytes);
        String key = java.util.Base64.getEncoder().encodeToString(randomBytes);
        // ok: java-insecure-random
        javax.servlet.http.Cookie rememberMe = new javax.servlet.http.Cookie("rememberMe", key);
        response.addCookie(rememberMe);
    }

    void weakThroughHelper(javax.servlet.http.HttpServletResponse response) throws Exception {
        java.util.Random numGen = new java.util.Random();
        byte[] randomBytes = new byte[40];
        fill(numGen, randomBytes);
        String key = java.util.Base64.getEncoder().encodeToString(randomBytes);
        // ruleid: java-insecure-random
        javax.servlet.http.Cookie rememberMe = new javax.servlet.http.Cookie("rememberMe", key);
        response.addCookie(rememberMe);
    }

    void weakValueFromHelper(javax.servlet.http.HttpServletResponse response) throws Exception {
        String key = Long.toHexString(nextValue());
        // ruleid: java-insecure-random
        javax.servlet.http.Cookie rememberMe = new javax.servlet.http.Cookie("rememberMe", key);
        response.addCookie(rememberMe);
    }

    private void fill(java.util.Random generator, byte[] barray) {
        generator.nextBytes(barray);
    }

    private long nextValue() {
        return new java.util.Random().nextLong();
    }
}

// a secret drawn at class initialisation, in a class with no other use of Random
class SigningKeys {
    public static final String[] SECRETS = {"victory", "business", "available"};
    // ruleid: java-insecure-random
    public static final String JWT_SECRET = SECRETS[new java.util.Random().nextInt(SECRETS.length)];
}
