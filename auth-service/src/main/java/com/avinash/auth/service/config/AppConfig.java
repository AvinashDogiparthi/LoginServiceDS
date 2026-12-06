package com.avinash.auth.service.config;

import com.avinash.auth.sdk.AuthFilter;
import com.avinash.auth.sdk.JwtVerifier;
import com.avinash.auth.service.security.SigningKeyProvider;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.security.SecureRandom;
import java.time.Clock;
import java.util.List;

@Configuration
public class AppConfig {

    @Bean
    public Clock clock() {
        return Clock.systemUTC();
    }

    @Bean
    public SecureRandom secureRandom() {
        return new SecureRandom();
    }

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder(12);
    }

    /** Same verifier other services get from auth-sdk, but backed by our local key — no HTTP hop. */
    @Bean
    public JwtVerifier jwtVerifier(SigningKeyProvider keys, AuthProperties props) {
        return new JwtVerifier(keys.jwkSource(), props.issuer());
    }

    /** Only these endpoints need a caller identity; everything else in auth-service is public. */
    @Bean
    public FilterRegistrationBean<AuthFilter> authFilter(JwtVerifier verifier) {
        FilterRegistrationBean<AuthFilter> reg = new FilterRegistrationBean<>(new AuthFilter(verifier, List.of()));
        reg.addUrlPatterns("/api/v1/auth/me", "/api/v1/auth/logout", "/api/v1/auth/logout-all");
        return reg;
    }
}
