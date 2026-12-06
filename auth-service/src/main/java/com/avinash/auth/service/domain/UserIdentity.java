package com.avinash.auth.service.domain;

import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Link between a user and an external OAuth account (e.g. google:1234). */
@Entity
@Table(name = "user_identities")
public class UserIdentity {

    @Id
    private UUID id;
    private UUID userId;
    private String provider;
    private String providerUserId;
    private Instant createdAt;

    protected UserIdentity() {}

    public static UserIdentity create(UUID userId, String provider, String providerUserId, Instant now) {
        UserIdentity i = new UserIdentity();
        i.id = UUID.randomUUID();
        i.userId = userId;
        i.provider = provider;
        i.providerUserId = providerUserId;
        i.createdAt = now;
        return i;
    }

    public UUID getUserId() { return userId; }
    public String getProvider() { return provider; }
    public String getProviderUserId() { return providerUserId; }
}
