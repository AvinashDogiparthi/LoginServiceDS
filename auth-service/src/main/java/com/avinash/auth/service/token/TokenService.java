package com.avinash.auth.service.token;

import com.avinash.auth.sdk.JwtVerifier;
import com.avinash.auth.service.config.AuthProperties;
import com.avinash.auth.service.domain.User;
import com.avinash.auth.service.domain.UserSession;
import com.avinash.auth.service.error.AuthException;
import com.avinash.auth.service.repository.UserRepository;
import com.avinash.auth.service.repository.UserSessionRepository;
import com.avinash.auth.service.security.SecretHasher;
import com.avinash.auth.service.security.SigningKeyProvider;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.UUID;

/**
 * Access token: RS256 JWT, short-lived, verified statelessly by every service via auth-sdk.
 * Refresh token: opaque random string, stored hashed in sessions, rotated on every use.
 */
@Service
public class TokenService {

    private static final Logger log = LoggerFactory.getLogger(TokenService.class);

    private final SigningKeyProvider keys;
    private final SecretHasher hasher;
    private final UserSessionRepository sessions;
    private final UserRepository users;
    private final AuthProperties props;
    private final Clock clock;

    public TokenService(SigningKeyProvider keys, SecretHasher hasher, UserSessionRepository sessions,
                        UserRepository users, AuthProperties props, Clock clock) {
        this.keys = keys;
        this.hasher = hasher;
        this.sessions = sessions;
        this.users = users;
        this.props = props;
        this.clock = clock;
    }

    /** Starts a new session (login / signup / OAuth). */
    public TokenResponse issueTokens(User user, String userAgent, String ip) {
        Instant now = clock.instant();
        String refresh = hasher.randomToken();
        UserSession session = sessions.save(UserSession.create(
                user.getId(), hasher.hash(refresh), userAgent, ip, now, now.plus(props.refreshTokenTtl())));
        return response(user, session.getId(), refresh, now);
    }

    /**
     * Rotates the refresh token. If an already-rotated token is presented, someone replayed it
     * (stolen token or buggy client) — the whole session is revoked.
     */
    @Transactional(noRollbackFor = AuthException.class)
    public TokenResponse refresh(String refreshToken) {
        Instant now = clock.instant();
        String hash = hasher.hash(refreshToken);

        UserSession session = sessions.findByRefreshTokenHash(hash).orElse(null);
        if (session == null) {
            sessions.findByPreviousRefreshTokenHash(hash).ifPresent(reused -> {
                log.warn("Refresh token reuse detected; revoking session {}", reused.getId());
                reused.revoke(now);
            });
            throw AuthException.invalidToken();
        }
        if (!session.isUsable(now)) {
            throw AuthException.invalidToken();
        }
        User user = users.findById(session.getUserId()).orElseThrow(AuthException::invalidToken);
        if (!user.isActive()) {
            session.revoke(now);
            throw AuthException.inactive();
        }

        String newRefresh = hasher.randomToken();
        session.rotate(hasher.hash(newRefresh), now);
        return response(user, session.getId(), newRefresh, now);
    }

    @Transactional
    public void revoke(UUID sessionId) {
        sessions.findById(sessionId).ifPresent(s -> s.revoke(clock.instant()));
    }

    public void revokeAll(UUID userId) {
        sessions.revokeAllForUser(userId, clock.instant());
    }

    /** Stronger than JWT validity alone: also rejects tokens whose session was logged out. */
    public void requireActiveSession(UUID sessionId) {
        UserSession s = sessions.findById(sessionId).orElseThrow(AuthException::invalidToken);
        if (!s.isUsable(clock.instant())) {
            throw AuthException.invalidToken();
        }
    }

    private TokenResponse response(User user, UUID sessionId, String refresh, Instant now) {
        return new TokenResponse(accessToken(user, sessionId, now), refresh, "Bearer",
                props.accessTokenTtl().toSeconds());
    }

    String accessToken(User user, UUID sessionId, Instant now) {
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .issuer(props.issuer())
                .subject(user.getId().toString())
                .claim(JwtVerifier.CLAIM_SESSION_ID, sessionId.toString())
                .claim(JwtVerifier.CLAIM_ROLES, List.copyOf(user.getRoles()))
                .claim(JwtVerifier.CLAIM_TOKEN_USE, JwtVerifier.TOKEN_USE_ACCESS)
                .jwtID(UUID.randomUUID().toString())
                .issueTime(Date.from(now))
                .expirationTime(Date.from(now.plus(props.accessTokenTtl())))
                .build();
        SignedJWT jwt = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(keys.keyId()).type(JOSEObjectType.JWT).build(),
                claims);
        try {
            jwt.sign(keys.signer());
        } catch (JOSEException e) {
            throw new IllegalStateException("Failed to sign access token", e);
        }
        return jwt.serialize();
    }
}
