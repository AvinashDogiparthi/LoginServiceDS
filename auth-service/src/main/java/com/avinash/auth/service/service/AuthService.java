package com.avinash.auth.service.service;

import com.avinash.auth.service.domain.Enums.CodeType;
import com.avinash.auth.service.domain.User;
import com.avinash.auth.service.domain.UserCredential;
import com.avinash.auth.service.error.AuthException;
import com.avinash.auth.service.otp.OtpService;
import com.avinash.auth.service.provider.AuthProviderRegistry;
import com.avinash.auth.service.repository.UserCredentialRepository;
import com.avinash.auth.service.repository.UserRepository;
import com.avinash.auth.service.token.TokenResponse;
import com.avinash.auth.service.token.TokenService;
import com.avinash.auth.service.web.dto.LoginRequest;
import com.avinash.auth.service.web.dto.Requests;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Instant;
import java.util.Locale;
import java.util.UUID;

/**
 * Orchestrates the public flows. login() is intentionally NOT @Transactional:
 * lockout / OTP attempt counters must be persisted even when authentication fails.
 */
@Service
public class AuthService {

    private final AuthProviderRegistry providers;
    private final TokenService tokens;
    private final OtpService otp;
    private final UserRepository users;
    private final UserCredentialRepository credentials;
    private final PasswordEncoder encoder;
    private final Clock clock;

    public AuthService(AuthProviderRegistry providers, TokenService tokens, OtpService otp, UserRepository users,
                       UserCredentialRepository credentials, PasswordEncoder encoder, Clock clock) {
        this.providers = providers;
        this.tokens = tokens;
        this.otp = otp;
        this.users = users;
        this.credentials = credentials;
        this.encoder = encoder;
        this.clock = clock;
    }

    @Transactional
    public TokenResponse signup(Requests.Signup req, String userAgent, String ip) {
        String email = normalizeEmail(req.email());
        if (users.existsByEmail(email)) {
            throw AuthException.conflict("email_taken", "An account with this email already exists");
        }
        if (req.username() != null && users.existsByUsername(req.username())) {
            throw AuthException.conflict("username_taken", "Username is taken");
        }
        Instant now = clock.instant();
        User user = users.save(User.create(email, req.username(), false, now));
        credentials.save(UserCredential.create(user.getId(), encoder.encode(req.password()), now));
        return tokens.issueTokens(user, userAgent, ip);
    }

    public TokenResponse login(LoginRequest req, String userAgent, String ip) {
        User user = providers.get(req.method()).authenticate(req);
        return tokens.issueTokens(user, userAgent, ip);
    }

    public TokenResponse refresh(String refreshToken) {
        return tokens.refresh(refreshToken);
    }

    public void logout(UUID sessionId) {
        tokens.revoke(sessionId);
    }

    public void logoutAll(UUID userId) {
        tokens.revokeAll(userId);
    }

    public void sendLoginOtp(String email) {
        otp.send(normalizeEmail(email), CodeType.LOGIN);
    }

    /** Always succeeds from the caller's view so the endpoint can't be used to probe which emails exist. */
    public void forgotPassword(String email) {
        String normalized = normalizeEmail(email);
        if (users.existsByEmail(normalized)) {
            otp.send(normalized, CodeType.PASSWORD_RESET);
        }
    }

    /** Also works for OAuth/OTP-only users (creates their first password). Logs out every device. */
    public void resetPassword(Requests.ResetPassword req) {
        String email = normalizeEmail(req.email());
        otp.verify(email, CodeType.PASSWORD_RESET, req.code());
        User user = users.findByEmail(email).orElseThrow(AuthException::invalidCode);

        Instant now = clock.instant();
        String hash = encoder.encode(req.newPassword());
        UserCredential cred = credentials.findById(user.getId())
                .map(c -> { c.changePassword(hash, now); return c; })
                .orElseGet(() -> UserCredential.create(user.getId(), hash, now));
        credentials.save(cred);
        user.markEmailVerified(now);   // proved control of the inbox
        users.save(user);
        tokens.revokeAll(user.getId());
    }

    public User me(UUID userId, UUID sessionId) {
        tokens.requireActiveSession(sessionId);
        return users.findById(userId).orElseThrow(AuthException::invalidToken);
    }

    private static String normalizeEmail(String email) {
        return email.trim().toLowerCase(Locale.ROOT);
    }
}
