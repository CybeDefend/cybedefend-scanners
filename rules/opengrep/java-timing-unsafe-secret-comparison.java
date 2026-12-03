// Annotated test file for java-timing-unsafe-secret-comparison. Deliberately vulnerable: do not run.
package com.example.webhooks;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Objects;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import javax.servlet.http.HttpServletRequest;

public class WebhookController {
    private String apiKey;

    public boolean github(HttpServletRequest request, byte[] body, byte[] secret) throws Exception {
        String signature = request.getHeader("X-Hub-Signature-256");
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(secret, "HmacSHA256"));
        String expected = "sha256=" + HexFormat.of().formatHex(mac.doFinal(body));
        // ruleid: java-timing-unsafe-secret-comparison
        return expected.equals(signature);
    }

    public boolean rawBytes(Mac mac, byte[] body, byte[] provided) {
        // ruleid: java-timing-unsafe-secret-comparison
        return Arrays.equals(mac.doFinal(body), provided);
    }

    public boolean computed(byte[] computedSignature, byte[] header) {
        // ruleid: java-timing-unsafe-secret-comparison
        return Arrays.equals(computedSignature, header);
    }

    public boolean apiKeyFilter(HttpServletRequest request) {
        // ruleid: java-timing-unsafe-secret-comparison
        return request.getHeader("X-Api-Key").equals(apiKey);
    }

    public boolean reset(User user, String token) {
        // ruleid: java-timing-unsafe-secret-comparison
        return Objects.equals(user.getResetToken(), token);
    }

    public boolean csrf(HttpServletRequest request, String sessionCsrfToken) {
        // ruleid: java-timing-unsafe-secret-comparison
        return sessionCsrfToken.equalsIgnoreCase(request.getParameter("_csrf"));
    }

    // --- safe shapes ---

    public boolean safe(Mac mac, byte[] body, String header) {
        byte[] expected = mac.doFinal(body);
        // ok: java-timing-unsafe-secret-comparison
        return MessageDigest.isEqual(expected, header.getBytes(StandardCharsets.UTF_8));
    }

    public boolean metadata(String tokenType, String apiKeyName, String name, String signature) {
        // ok: java-timing-unsafe-secret-comparison
        if ("Bearer".equals(tokenType)) return true;
        // ok: java-timing-unsafe-secret-comparison
        if (apiKeyName.equals(name)) return true;
        // ok: java-timing-unsafe-secret-comparison
        return signature.equals("");
    }

    public boolean literals(String name, String secret) {
        // ok: java-timing-unsafe-secret-comparison
        if ("Configure Totp".equals(name)) return true;
        // ok: java-timing-unsafe-secret-comparison
        return secret.equals("password");
    }

    public boolean methodSignatures(Method a, Method b) {
        // ok: java-timing-unsafe-secret-comparison
        return a.getSignature().equals(b.getSignature());
    }

    public boolean checksum(byte[] digest, byte[] expectedDigest) {
        // ok: java-timing-unsafe-secret-comparison
        return Arrays.equals(digest, expectedDigest);
    }

    @Override
    public boolean equals(Object o) {
        WebhookController other = (WebhookController) o;
        // ok: java-timing-unsafe-secret-comparison
        return apiKey.equals(other.apiKey);
    }
}

// Adversarial cases (fully qualified names, look-alikes, safe twins).
class Round5_java_timing_unsafe_secret_comparison {
    boolean checks(javax.servlet.http.HttpServletRequest req, String expectedSignature, String apiKey) {
        // ruleid: java-timing-unsafe-secret-comparison
        boolean a = expectedSignature.equals(req.getHeader("X-Signature"));
        // ok: java-timing-unsafe-secret-comparison
        boolean b = java.security.MessageDigest.isEqual(expectedSignature.getBytes(), req.getHeader("X-Signature").getBytes());
        // ruleid: java-timing-unsafe-secret-comparison
        boolean c = apiKey.equals(req.getHeader("X-Api-Key"));
        return a && b && c;
    }
}
