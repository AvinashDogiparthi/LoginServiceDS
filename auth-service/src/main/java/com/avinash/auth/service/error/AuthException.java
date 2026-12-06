package com.avinash.auth.service.error;

import org.springframework.http.HttpStatus;

/** Business error with a stable machine-readable code for clients. */
public class AuthException extends RuntimeException {

    private final HttpStatus status;
    private final String code;

    public AuthException(HttpStatus status, String code, String message) {
        super(message);
        this.status = status;
        this.code = code;
    }

    public HttpStatus status() {
        return status;
    }

    public String code() {
        return code;
    }

    public static AuthException invalidCredentials() {
        return new AuthException(HttpStatus.UNAUTHORIZED, "invalid_credentials", "Invalid credentials");
    }

    public static AuthException invalidToken() {
        return new AuthException(HttpStatus.UNAUTHORIZED, "invalid_token", "Invalid or expired token");
    }

    public static AuthException invalidCode() {
        return new AuthException(HttpStatus.BAD_REQUEST, "invalid_code", "Invalid or expired code");
    }

    public static AuthException locked() {
        return new AuthException(HttpStatus.LOCKED, "account_locked", "Too many failed attempts; try again later");
    }

    public static AuthException inactive() {
        return new AuthException(HttpStatus.FORBIDDEN, "account_inactive", "Account is not active");
    }

    public static AuthException tooManyRequests() {
        return new AuthException(HttpStatus.TOO_MANY_REQUESTS, "rate_limited", "Too many requests; try again later");
    }

    public static AuthException conflict(String code, String message) {
        return new AuthException(HttpStatus.CONFLICT, code, message);
    }

    public static AuthException badRequest(String code, String message) {
        return new AuthException(HttpStatus.BAD_REQUEST, code, message);
    }

    public static AuthException notFound(String code, String message) {
        return new AuthException(HttpStatus.NOT_FOUND, code, message);
    }
}
