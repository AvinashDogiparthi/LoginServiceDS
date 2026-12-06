package com.avinash.auth.service.provider;

import com.avinash.auth.service.domain.Enums.AuthMethod;
import com.avinash.auth.service.domain.User;
import com.avinash.auth.service.web.dto.LoginRequest;

/**
 * One credential-based login method. To add a method (e.g. PHONE_OTP): add the enum value,
 * implement this interface as a @Component — the registry picks it up automatically.
 */
public interface AuthProvider {

    AuthMethod method();

    /** Returns the authenticated, active user or throws {@code AuthException}. */
    User authenticate(LoginRequest request);
}
