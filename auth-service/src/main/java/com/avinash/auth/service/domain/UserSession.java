package com.avinash.auth.service.domain;

import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** One logged-in device. Holds the hash of the current refresh token (and the previous one, for reuse detection). */
@Entity
@Table(name = "sessions")
public class UserSession {

    @Id
    private UUID id;
    private UUID userId;
    private String refreshTokenHash;
    private String previousRefreshTokenHash;
    private String userAgent;
    private String ip;
    private Instant createdAt;
    private Instant lastUsedAt;
    private Instant expiresAt;
    private Instant revokedAt;

    protected UserSession() {}

    public static UserSession create(UUID userId, String refreshTokenHash, String userAgent, String ip,
                                     Instant now, Instant expiresAt) {
        UserSession s = new UserSession();
        s.id = UUID.randomUUID();
        s.userId = userId;
        s.refreshTokenHash = refreshTokenHash;
        s.userAgent = userAgent == null ? null : userAgent.substring(0, Math.min(userAgent.length(), 512));
        s.ip = ip;
        s.createdAt = now;
        s.lastUsedAt = now;
        s.expiresAt = expiresAt;
        return s;
    }

    public boolean isUsable(Instant now) {
        return revokedAt == null && now.isBefore(expiresAt);
    }

    public void rotate(String newRefreshTokenHash, Instant now) {
        previousRefreshTokenHash = refreshTokenHash;
        refreshTokenHash = newRefreshTokenHash;
        lastUsedAt = now;
    }

    public void revoke(Instant now) {
        if (revokedAt == null) {
            revokedAt = now;
        }
    }

    public UUID getId() { return id; }
    public UUID getUserId() { return userId; }
    public String getRefreshTokenHash() { return refreshTokenHash; }
    public String getPreviousRefreshTokenHash() { return previousRefreshTokenHash; }
    public Instant getRevokedAt() { return revokedAt; }
}
