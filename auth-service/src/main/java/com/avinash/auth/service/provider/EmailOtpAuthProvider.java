package com.avinash.auth.service.provider;

import com.avinash.auth.service.domain.Enums.AuthMethod;
import com.avinash.auth.service.domain.Enums.CodeType;
import com.avinash.auth.service.domain.User;
import com.avinash.auth.service.error.AuthException;
import com.avinash.auth.service.otp.OtpService;
import com.avinash.auth.service.repository.UserRepository;
import com.avinash.auth.service.web.dto.LoginRequest;
import org.springframework.stereotype.Component;

import java.time.Clock;
import java.time.Instant;
import java.util.Locale;

/**
 * Passwordless login: POST /otp/send, then login with method=EMAIL_OTP + code.
 * Creates the account on first login (passwordless signup) and marks the email verified.
 */
@Component
public class EmailOtpAuthProvider implements AuthProvider {

    private final OtpService otp;
    private final UserRepository users;
    private final Clock clock;

    public EmailOtpAuthProvider(OtpService otp, UserRepository users, Clock clock) {
        this.otp = otp;
        this.users = users;
        this.clock = clock;
    }

    @Override
    public AuthMethod method() {
        return AuthMethod.EMAIL_OTP;
    }

    @Override
    public User authenticate(LoginRequest request) {
        String email = request.identifier().trim().toLowerCase(Locale.ROOT);
        otp.verify(email, CodeType.LOGIN, request.code());

        Instant now = clock.instant();
        User user = users.findByEmail(email).orElseGet(() -> User.create(email, null, true, now));
        if (!user.isActive()) {
            throw AuthException.inactive();
        }
        user.markEmailVerified(now);
        return users.save(user);
    }
}
