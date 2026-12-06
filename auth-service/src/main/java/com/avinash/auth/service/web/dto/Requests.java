package com.avinash.auth.service.web.dto;

import com.fasterxml.jackson.annotation.JsonProperty;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

/** Request bodies. Password max 64 because BCrypt only uses the first 72 bytes. */
public final class Requests {

    private Requests() {}

    public record Signup(
            @NotBlank @Email @Size(max = 254) String email,
            @NotBlank @Size(min = 8, max = 64) String password,
            @Size(min = 3, max = 50) @Pattern(regexp = "^[A-Za-z0-9_.-]+$") String username) {
    }

    public record Refresh(@JsonProperty("refresh_token") @NotBlank String refreshToken) {}

    public record EmailOnly(@NotBlank @Email @Size(max = 254) String email) {}

    public record ResetPassword(
            @NotBlank @Email @Size(max = 254) String email,
            @NotBlank @Size(max = 10) String code,
            @NotBlank @Size(min = 8, max = 64) String newPassword) {
    }
}
