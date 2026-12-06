package com.avinash.auth.service.otp;

import com.avinash.auth.service.domain.Enums.CodeType;

/** Delivery channel for OTPs. Replace {@link LoggingOtpSender} with an email/SMS implementation. */
public interface OtpSender {

    void send(String target, CodeType type, String code);
}
