package com.avinash.auth.service.provider;

import com.avinash.auth.service.config.AuthProperties;
import com.avinash.auth.service.domain.Enums.AuthMethod;
import com.avinash.auth.service.domain.User;
import com.avinash.auth.service.domain.UserCredential;
import com.avinash.auth.service.error.AuthException;
import com.avinash.auth.service.repository.UserCredentialRepository;
import com.avinash.auth.service.repository.UserRepository;
import com.avinash.auth.service.web.dto.LoginRequest;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

import java.time.Clock;
import java.time.Instant;
import java.util.Locale;

/** Email-or-username + password, with lockout after repeated failures. */
@Component
public class PasswordAuthProvider implements AuthProvider {

    private final UserRepository users;
    private final UserCredentialRepository credentials;
    private final PasswordEncoder encoder;
    private final AuthProperties props;
    private final Clock clock;
    /** Compared against when the user doesn't exist, so response time doesn't reveal account existence. */
    private final String dummyHash;

    public PasswordAuthProvider(UserRepository users, UserCredentialRepository credentials, PasswordEncoder encoder,
                                AuthProperties props, Clock clock) {
        this.users = users;
        this.credentials = credentials;
        this.encoder = encoder;
        this.props = props;
        this.clock = clock;
        this.dummyHash = encoder.encode("timing-equalizer");
    }

    @Override
    public AuthMethod method() {
        return AuthMethod.PASSWORD;
    }

    @Override
    public User authenticate(LoginRequest request) {
        if (request.password() == null || request.password().isEmpty()) {
            throw AuthException.badRequest("password_required", "password is required");
        }
        String identifier = request.identifier().trim();
        User user = (identifier.contains("@")
                ? users.findByEmail(identifier.toLowerCase(Locale.ROOT))
                : users.findByUsername(identifier)).orElse(null);
        UserCredential cred = user == null ? null : credentials.findById(user.getId()).orElse(null);
        if (cred == null) {
            encoder.matches(request.password(), dummyHash);
            throw AuthException.invalidCredentials();
        }

        Instant now = clock.instant();
        if (cred.isLocked(now)) {
            throw AuthException.locked();
        }
        if (!encoder.matches(request.password(), cred.getPasswordHash())) {
            cred.registerFailure(props.maxFailedAttempts(), props.lockDuration(), now);
            credentials.save(cred);
            throw AuthException.invalidCredentials();
        }
        cred.resetFailures(now);
        credentials.save(cred);

        if (!user.isActive()) {
            throw AuthException.inactive();
        }
        return user;
    }
}
