package com.avinash.auth.sdk;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.jwk.source.JWKSourceBuilder;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.proc.ConfigurableJWTProcessor;
import com.nimbusds.jwt.proc.DefaultJWTClaimsVerifier;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;

import java.net.MalformedURLException;
import java.net.URI;
import java.text.ParseException;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

/**
 * Verifies RS256 access tokens issued by auth-service.
 * Checks signature (key looked up by kid), issuer, expiry and token_use=access.
 */
public class JwtVerifier {

    public static final String CLAIM_SESSION_ID = "sid";
    public static final String CLAIM_ROLES = "roles";
    public static final String CLAIM_TOKEN_USE = "token_use";
    public static final String TOKEN_USE_ACCESS = "access";

    private final ConfigurableJWTProcessor<SecurityContext> processor;

    public JwtVerifier(JWKSource<SecurityContext> jwkSource, String issuer) {
        Objects.requireNonNull(issuer, "issuer is required");
        DefaultJWTProcessor<SecurityContext> p = new DefaultJWTProcessor<>();
        p.setJWSKeySelector(new JWSVerificationKeySelector<>(JWSAlgorithm.RS256, jwkSource));
        p.setJWTClaimsSetVerifier(new DefaultJWTClaimsVerifier<>(
                new JWTClaimsSet.Builder().issuer(issuer).claim(CLAIM_TOKEN_USE, TOKEN_USE_ACCESS).build(),
                Set.of("sub", "exp", "iat", CLAIM_SESSION_ID)));
        this.processor = p;
    }

    /** Remote JWKS (cached + refreshed by Nimbus). Use from any service other than auth-service. */
    public static JwtVerifier fromJwksUri(String jwksUri, String issuer) throws MalformedURLException {
        JWKSource<SecurityContext> source = JWKSourceBuilder.<SecurityContext>create(URI.create(jwksUri).toURL())
                .retrying(true)
                .build();
        return new JwtVerifier(source, issuer);
    }

    public AuthPrincipal verify(String token) {
        try {
            JWTClaimsSet claims = processor.process(token, null);
            List<String> roles = claims.getStringListClaim(CLAIM_ROLES);
            return new AuthPrincipal(
                    UUID.fromString(claims.getSubject()),
                    UUID.fromString(claims.getStringClaim(CLAIM_SESSION_ID)),
                    roles == null ? Set.of() : Set.copyOf(roles));
        } catch (ParseException | BadJOSEException | JOSEException | IllegalArgumentException e) {
            throw new InvalidTokenException("Invalid access token", e);
        }
    }
}
