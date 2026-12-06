package com.avinash.auth.service.web.dto;

import com.avinash.auth.service.domain.Enums.AuthMethod;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

/**
 * PASSWORD:  identifier = email or username, password required.
 * EMAIL_OTP: identifier = email, code required.
 */
public record LoginRequest(
        @NotNull AuthMethod method,
        @NotBlank @Size(max = 254) String identifier,
        @Size(max = 64) String password,
        @Size(max = 10) String code) {
}
