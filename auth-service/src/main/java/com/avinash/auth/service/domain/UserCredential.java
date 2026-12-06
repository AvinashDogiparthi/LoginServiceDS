package com.avinash.auth.service.domain;

import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Duration;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "user_credentials")
public class UserCredential {

    @Id
    private UUID userId;
    private String passwordHash;
    private int failedAttempts;
    private Instant lockedUntil;
    private Instant updatedAt;

    protected UserCredential() {}

    public static UserCredential create(UUID userId, String passwordHash, Instant now) {
        UserCredential c = new UserCredential();
        c.userId = userId;
        c.passwordHash = passwordHash;
        c.updatedAt = now;
        return c;
    }

    public boolean isLocked(Instant now) {
        return lockedUntil != null && now.isBefore(lockedUntil);
    }

    /** Locks the account for {@code lockFor} once {@code maxAttempts} consecutive failures are reached. */
    public void registerFailure(int maxAttempts, Duration lockFor, Instant now) {
        failedAttempts++;
        if (failedAttempts >= maxAttempts) {
            lockedUntil = now.plus(lockFor);
            failedAttempts = 0;
        }
        updatedAt = now;
    }

    public void resetFailures(Instant now) {
        if (failedAttempts != 0 || lockedUntil != null) {
            failedAttempts = 0;
            lockedUntil = null;
            updatedAt = now;
        }
    }

    public void changePassword(String newHash, Instant now) {
        passwordHash = newHash;
        failedAttempts = 0;
        lockedUntil = null;
        updatedAt = now;
    }

    public UUID getUserId() { return userId; }
    public String getPasswordHash() { return passwordHash; }
    public int getFailedAttempts() { return failedAttempts; }
}
