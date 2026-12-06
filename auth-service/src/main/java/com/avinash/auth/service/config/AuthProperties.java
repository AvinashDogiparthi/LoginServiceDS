package com.avinash.auth.service.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.time.Duration;
import java.util.List;
import java.util.Map;

@ConfigurationProperties("auth")
public record AuthProperties(
        String issuer,
        Duration accessTokenTtl,
        Duration refreshTokenTtl,
        int maxFailedAttempts,
        Duration lockDuration,
        Duration otpTtl,
        int otpMaxAttempts,
        int otpMaxSendsPerHour,
        String hashSecret,
        String signingKeyPath,
        String signingKeyId,
        Map<String, OAuthProvider> oauth) {

    public AuthProperties {
        if (issuer == null || issuer.isBlank()) {
            throw new IllegalArgumentException("auth.issuer is required");
        }
        if (hashSecret == null || hashSecret.length() < 32) {
            throw new IllegalArgumentException("auth.hash-secret must be at least 32 characters");
        }
        oauth = oauth == null ? Map.of() : Map.copyOf(oauth);
    }

    public record OAuthProvider(
            String clientId,
            String clientSecret,
            String authorizationUri,
            String tokenUri,
            String userInfoUri,
            List<String> scopes,
            String redirectUri,
            String userIdAttribute,
            String emailAttribute,
            String emailVerifiedAttribute) {

        public boolean enabled() {
            return clientId != null && !clientId.isBlank();
        }
    }
}
