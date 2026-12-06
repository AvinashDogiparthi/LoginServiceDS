package com.avinash.auth.sdk;

import org.springframework.web.context.request.RequestAttributes;
import org.springframework.web.context.request.RequestContextHolder;

import java.util.Optional;

/** Access the current request's {@link AuthPrincipal}, set by {@link AuthFilter}. */
public final class AuthContext {

    public static final String REQUEST_ATTR = AuthPrincipal.class.getName();

    private AuthContext() {}

    public static Optional<AuthPrincipal> current() {
        RequestAttributes attrs = RequestContextHolder.getRequestAttributes();
        if (attrs == null) {
            return Optional.empty();
        }
        return Optional.ofNullable((AuthPrincipal) attrs.getAttribute(REQUEST_ATTR, RequestAttributes.SCOPE_REQUEST));
    }

    public static AuthPrincipal require() {
        return current().orElseThrow(() -> new InvalidTokenException("No authenticated principal on this request"));
    }
}
