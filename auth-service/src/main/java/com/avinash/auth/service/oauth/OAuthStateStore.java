package com.avinash.auth.service.oauth;

import org.springframework.stereotype.Component;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Pending OAuth logins keyed by `state` (CSRF protection) holding the PKCE verifier.
 * GAP: in-memory => single instance only. Move to the shared cache (meta-cortex/Redis) before running 2+ replicas.
 */
@Component
public class OAuthStateStore {

    private static final Duration TTL = Duration.ofMinutes(10);

    public record Pending(String provider, String codeVerifier, Instant expiresAt) {}

    private final Map<String, Pending> pending = new ConcurrentHashMap<>();
    private final Clock clock;

    public OAuthStateStore(Clock clock) {
        this.clock = clock;
    }

    public void put(String state, String provider, String codeVerifier) {
        Instant now = clock.instant();
        pending.values().removeIf(p -> p.expiresAt().isBefore(now));
        pending.put(state, new Pending(provider, codeVerifier, now.plus(TTL)));
    }

    /** One-shot: the state is removed whether or not it is still valid. */
    public Optional<Pending> consume(String state) {
        Pending p = pending.remove(state);
        if (p == null || p.expiresAt().isBefore(clock.instant())) {
            return Optional.empty();
        }
        return Optional.of(p);
    }
}
