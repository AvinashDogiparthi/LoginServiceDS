package com.avinash.auth.service.provider;

import com.avinash.auth.service.domain.Enums.AuthMethod;
import com.avinash.auth.service.error.AuthException;
import org.springframework.stereotype.Component;

import java.util.EnumMap;
import java.util.List;
import java.util.Map;

@Component
public class AuthProviderRegistry {

    private final Map<AuthMethod, AuthProvider> providers = new EnumMap<>(AuthMethod.class);

    public AuthProviderRegistry(List<AuthProvider> all) {
        for (AuthProvider p : all) {
            if (providers.putIfAbsent(p.method(), p) != null) {
                throw new IllegalStateException("Duplicate AuthProvider for " + p.method());
            }
        }
    }

    public AuthProvider get(AuthMethod method) {
        AuthProvider p = providers.get(method);
        if (p == null) {
            throw AuthException.badRequest("unsupported_method", "Login method not supported: " + method);
        }
        return p;
    }
}
