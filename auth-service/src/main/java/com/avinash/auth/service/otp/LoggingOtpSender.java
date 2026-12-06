package com.avinash.auth.service.otp;

import com.avinash.auth.service.domain.Enums.CodeType;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/** DEV ONLY: prints OTPs to the log. Replace by adding an email/SMS OtpSender annotated @Primary. */
@Component
public class LoggingOtpSender implements OtpSender {

    private static final Logger log = LoggerFactory.getLogger(LoggingOtpSender.class);

    @Override
    public void send(String target, CodeType type, String code) {
        log.warn("[DEV OTP] {} code for {}: {}", type, target, code);
    }
}
