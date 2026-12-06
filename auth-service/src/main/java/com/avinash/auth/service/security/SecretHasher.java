package com.avinash.auth.service.security;

import com.avinash.auth.service.config.AuthProperties;
import org.springframework.stereotype.Component;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;

/**
 * HMAC-SHA256 with a server-side secret for refresh tokens and OTPs.
 * Keyed (not plain SHA-256) so a leaked DB can't brute-force 6-digit OTPs offline.
 * Passwords use BCrypt instead — see PasswordEncoder bean.
 */
@Component
public class SecretHasher {

    private static final String ALGO = "HmacSHA256";

    private final SecretKeySpec key;
    private final SecureRandom random;

    public SecretHasher(AuthProperties props, SecureRandom random) {
        this.key = new SecretKeySpec(props.hashSecret().getBytes(StandardCharsets.UTF_8), ALGO);
        this.random = random;
    }

    public String hash(String value) {
        try {
            Mac mac = Mac.getInstance(ALGO);
            mac.init(key);
            return HexFormat.of().formatHex(mac.doFinal(value.getBytes(StandardCharsets.UTF_8)));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HMAC unavailable", e);
        }
    }

    public boolean matches(String raw, String expectedHash) {
        return MessageDigest.isEqual(
                hash(raw).getBytes(StandardCharsets.US_ASCII),
                expectedHash.getBytes(StandardCharsets.US_ASCII));
    }

    /** 256-bit URL-safe random string (refresh tokens, OAuth state, PKCE verifier). */
    public String randomToken() {
        byte[] bytes = new byte[32];
        random.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    public String randomDigits(int length) {
        StringBuilder sb = new StringBuilder(length);
        for (int i = 0; i < length; i++) {
            sb.append(random.nextInt(10));
        }
        return sb.toString();
    }
}
