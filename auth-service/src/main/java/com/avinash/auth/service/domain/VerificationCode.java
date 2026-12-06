package com.avinash.auth.service.domain;

import com.avinash.auth.service.domain.Enums.CodeType;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import jakarta.persistence.Version;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "verification_codes")
public class VerificationCode {

    @Id
    private UUID id;
    private String target;
    @Enumerated(EnumType.STRING)
    private CodeType type;
    private String codeHash;
    private int attempts;
    @Version
    private Long version;   // guards against two concurrent consumes; null => Spring Data treats entity as new (persist, not merge)
    private Instant createdAt;
    private Instant expiresAt;
    private Instant consumedAt;

    protected VerificationCode() {}

    public static VerificationCode create(String target, CodeType type, String codeHash, Instant now, Instant expiresAt) {
        VerificationCode v = new VerificationCode();
        v.id = UUID.randomUUID();
        v.target = target;
        v.type = type;
        v.codeHash = codeHash;
        v.createdAt = now;
        v.expiresAt = expiresAt;
        return v;
    }

    public boolean isUsable(Instant now, int maxAttempts) {
        return consumedAt == null && now.isBefore(expiresAt) && attempts < maxAttempts;
    }

    public void registerFailedAttempt() {
        attempts++;
    }

    public void consume(Instant now) {
        consumedAt = now;
    }

    public String getCodeHash() { return codeHash; }
    public int getAttempts() { return attempts; }
}
