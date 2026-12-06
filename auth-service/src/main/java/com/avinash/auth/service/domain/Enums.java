package com.avinash.auth.service.domain;

/** Small enums kept together; each is nested and public. */
public final class Enums {

    private Enums() {}

    public enum UserStatus { ACTIVE, DISABLED }

    /** Credential-style login methods handled by an {@code AuthProvider}. OAuth uses the redirect flow instead. */
    public enum AuthMethod { PASSWORD, EMAIL_OTP }

    public enum CodeType { LOGIN, PASSWORD_RESET }
}
