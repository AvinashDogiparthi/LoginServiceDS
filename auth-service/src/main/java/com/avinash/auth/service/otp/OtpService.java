package com.avinash.auth.service.otp;

import com.avinash.auth.service.config.AuthProperties;
import com.avinash.auth.service.domain.Enums.CodeType;
import com.avinash.auth.service.domain.VerificationCode;
import com.avinash.auth.service.error.AuthException;
import com.avinash.auth.service.repository.VerificationCodeRepository;
import com.avinash.auth.service.security.SecretHasher;
import org.springframework.stereotype.Service;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;

/**
 * 6-digit one-time codes. Only the latest unconsumed code per (target, type) is valid.
 * Deliberately non-transactional: failed-attempt counters must persist even when verification fails.
 */
@Service
public class OtpService {

    private static final int CODE_LENGTH = 6;

    private final VerificationCodeRepository codes;
    private final SecretHasher hasher;
    private final OtpSender sender;
    private final AuthProperties props;
    private final Clock clock;

    public OtpService(VerificationCodeRepository codes, SecretHasher hasher, OtpSender sender,
                      AuthProperties props, Clock clock) {
        this.codes = codes;
        this.hasher = hasher;
        this.sender = sender;
        this.props = props;
        this.clock = clock;
    }

    public void send(String target, CodeType type) {
        Instant now = clock.instant();
        if (codes.countByTargetAndTypeAndCreatedAtAfter(target, type, now.minus(Duration.ofHours(1)))
                >= props.otpMaxSendsPerHour()) {
            throw AuthException.tooManyRequests();
        }
        String code = hasher.randomDigits(CODE_LENGTH);
        codes.save(VerificationCode.create(target, type, hasher.hash(material(target, type, code)),
                now, now.plus(props.otpTtl())));
        sender.send(target, type, code);
    }

    /** Throws {@link AuthException#invalidCode()} unless the code matches; consumes it on success. */
    public void verify(String target, CodeType type, String code) {
        if (code == null || code.isBlank()) {
            throw AuthException.invalidCode();
        }
        Instant now = clock.instant();
        VerificationCode vc = codes.findFirstByTargetAndTypeAndConsumedAtIsNullOrderByCreatedAtDesc(target, type)
                .orElseThrow(AuthException::invalidCode);
        if (!vc.isUsable(now, props.otpMaxAttempts())) {
            throw AuthException.invalidCode();
        }
        if (!hasher.matches(material(target, type, code.trim()), vc.getCodeHash())) {
            vc.registerFailedAttempt();
            codes.save(vc);
            throw AuthException.invalidCode();
        }
        vc.consume(now);
        codes.save(vc);   // @Version makes a concurrent second consume fail
    }

    private static String material(String target, CodeType type, String code) {
        return type + ":" + target + ":" + code;
    }
}
