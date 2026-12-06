package com.avinash.auth.sdk;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.core.Ordered;

import java.net.MalformedURLException;

/** Activates when auth.sdk.jwks-uri is set: every request needs a valid token except public-paths. */
@AutoConfiguration
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnProperty(prefix = "auth.sdk", name = "jwks-uri")
@EnableConfigurationProperties(AuthSdkProperties.class)
public class AuthSdkAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean
    public JwtVerifier authJwtVerifier(AuthSdkProperties props) throws MalformedURLException {
        return JwtVerifier.fromJwksUri(props.jwksUri(), props.issuer());
    }

    @Bean
    public FilterRegistrationBean<AuthFilter> authFilterRegistration(JwtVerifier verifier, AuthSdkProperties props) {
        FilterRegistrationBean<AuthFilter> reg = new FilterRegistrationBean<>(new AuthFilter(verifier, props.publicPaths()));
        reg.addUrlPatterns("/*");
        reg.setOrder(Ordered.HIGHEST_PRECEDENCE + 10);
        return reg;
    }
}
