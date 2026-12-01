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

}
