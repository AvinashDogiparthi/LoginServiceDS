package com.avinash.auth.service.token;

import com.avinash.auth.sdk.AuthPrincipal;
import com.avinash.auth.sdk.InvalidTokenException;
import com.avinash.auth.sdk.JwtVerifier;
import com.avinash.auth.service.config.AuthProperties;
import com.avinash.auth.service.domain.User;
import com.avinash.auth.service.domain.UserSession;
import com.avinash.auth.service.error.AuthException;
import com.avinash.auth.service.repository.UserRepository;
import com.avinash.auth.service.repository.UserSessionRepository;
import com.avinash.auth.service.security.SecretHasher;
import com.avinash.auth.service.security.SigningKeyProvider;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class TokenServiceTest {

    private static final String ISSUER = "http://auth.test";

    private final Clock clock = Clock.fixed(Instant.now(), ZoneOffset.UTC);
    private final UserSessionRepository sessions = mock(UserSessionRepository.class);
    private final UserRepository users = mock(UserRepository.class);
    private final AtomicReference<UserSession> stored = new AtomicReference<>();

    private SigningKeyProvider keys;
    private TokenService tokens;
    private User user;

    @BeforeEach
    void setUp() throws Exception {
        AuthProperties props = new AuthProperties(ISSUER, Duration.ofMinutes(15), Duration.ofDays(30), 5,
                Duration.ofMinutes(15), Duration.ofMinutes(10), 5, 5, "test-secret-0123456789-0123456789-abc",
                null, "test-kid", Map.of());
        keys = new SigningKeyProvider(props);
        tokens = new TokenService(keys, new SecretHasher(props, new SecureRandom()), sessions, users, props, clock);
        user = User.create("a@b.com", "avi", true, clock.instant());

        // Tiny in-memory stand-in for the sessions table.
        when(sessions.save(any(UserSession.class))).thenAnswer(inv -> {
            stored.set(inv.getArgument(0));
            return inv.getArgument(0);
        });
        when(sessions.findByRefreshTokenHash(anyString())).thenAnswer(inv ->
                Optional.ofNullable(stored.get()).filter(s -> s.getRefreshTokenHash().equals(inv.getArgument(0))));
        when(sessions.findByPreviousRefreshTokenHash(anyString())).thenAnswer(inv ->
                Optional.ofNullable(stored.get()).filter(s -> inv.getArgument(0).equals(s.getPreviousRefreshTokenHash())));
        when(users.findById(user.getId())).thenReturn(Optional.of(user));
    }

    @Test
    void accessTokenVerifiesWithSdk() {
        TokenResponse t = tokens.issueTokens(user, "junit", "127.0.0.1");

        AuthPrincipal p = new JwtVerifier(keys.jwkSource(), ISSUER).verify(t.accessToken());

        assertThat(p.userId()).isEqualTo(user.getId());
        assertThat(p.sessionId()).isEqualTo(stored.get().getId());
        assertThat(p.roles()).containsExactly(User.ROLE_USER);
    }

    @Test
    void sdkRejectsWrongIssuer() {
        TokenResponse t = tokens.issueTokens(user, "junit", "127.0.0.1");

        assertThatThrownBy(() -> new JwtVerifier(keys.jwkSource(), "http://evil").verify(t.accessToken()))
                .isInstanceOf(InvalidTokenException.class);
    }

    @Test
    void refreshRotatesAndReuseRevokesSession() {
        TokenResponse first = tokens.issueTokens(user, "junit", "127.0.0.1");

        TokenResponse second = tokens.refresh(first.refreshToken());
        assertThat(second.refreshToken()).isNotEqualTo(first.refreshToken());

        // Replaying the old token = theft signal: rejected, and the session dies.
        assertThatThrownBy(() -> tokens.refresh(first.refreshToken())).isInstanceOf(AuthException.class);
        assertThat(stored.get().getRevokedAt()).isNotNull();
        assertThatThrownBy(() -> tokens.refresh(second.refreshToken())).isInstanceOf(AuthException.class);
    }
}
