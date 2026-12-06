package com.avinash.auth.sdk;

import java.util.Set;
import java.util.UUID;

/** Authenticated caller, extracted from a verified access token. */
public record AuthPrincipal(UUID userId, UUID sessionId, Set<String> roles) {

    public boolean hasRole(String role) {
        return roles.contains(role);
    }
}
