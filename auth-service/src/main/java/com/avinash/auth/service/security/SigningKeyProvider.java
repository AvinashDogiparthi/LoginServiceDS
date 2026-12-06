package com.avinash.auth.service.security;

import com.avinash.auth.service.config.AuthProperties;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.util.Base64;

/**
 * Holds the RSA key used to sign access tokens. Public half is served at /.well-known/jwks.json.
 * Rotation: add the new key to JWKS first, switch signing after caches refresh, drop the old key after access-token TTL.
 */
@Component
public class SigningKeyProvider {

    private static final Logger log = LoggerFactory.getLogger(SigningKeyProvider.class);

    private final RSAKey rsaKey;
    private final JWSSigner signer;
    private final JWKSet publicJwkSet;

    public SigningKeyProvider(AuthProperties props) throws IOException, GeneralSecurityException, JOSEException {
        String path = props.signingKeyPath();
        if (path == null || path.isBlank()) {
            log.warn("auth.signing-key-path not set: generating an EPHEMERAL signing key. Dev only — tokens break on restart.");
            this.rsaKey = new RSAKeyGenerator(2048)
                    .keyID(props.signingKeyId())
                    .keyUse(KeyUse.SIGNATURE)
                    .algorithm(JWSAlgorithm.RS256)
                    .generate();
        } else {
            this.rsaKey = loadPkcs8(Path.of(path), props.signingKeyId());
        }
        this.signer = new RSASSASigner(rsaKey);
        this.publicJwkSet = new JWKSet(rsaKey.toPublicJWK());
    }

    private static RSAKey loadPkcs8(Path path, String kid) throws IOException, GeneralSecurityException {
        String b64 = Files.readString(path)
                .replace("-----BEGIN PRIVATE KEY-----", "")
                .replace("-----END PRIVATE KEY-----", "")
                .replaceAll("\\s", "");
        KeyFactory kf = KeyFactory.getInstance("RSA");
        RSAPrivateCrtKey priv = (RSAPrivateCrtKey) kf.generatePrivate(new PKCS8EncodedKeySpec(Base64.getDecoder().decode(b64)));
        RSAPublicKey pub = (RSAPublicKey) kf.generatePublic(new RSAPublicKeySpec(priv.getModulus(), priv.getPublicExponent()));
        return new RSAKey.Builder(pub)
                .privateKey(priv)
                .keyID(kid)
                .keyUse(KeyUse.SIGNATURE)
                .algorithm(JWSAlgorithm.RS256)
                .build();
    }

    public JWSSigner signer() {
        return signer;
    }

    public String keyId() {
        return rsaKey.getKeyID();
    }

    public JWKSet publicJwkSet() {
        return publicJwkSet;
    }

    public JWKSource<SecurityContext> jwkSource() {
        return new ImmutableJWKSet<>(publicJwkSet);
    }
}
