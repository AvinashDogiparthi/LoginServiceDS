package com.avinash.auth.sdk;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

import java.util.List;

/**
 * auth.sdk.jwks-uri     e.g. http://auth-service:8080/.well-known/jwks.json
 * auth.sdk.issuer       must equal auth-service's auth.issuer
 * auth.sdk.public-paths Ant patterns that skip auth, e.g. /health, /api/v1/problems/**
 */
@ConfigurationProperties("auth.sdk")
public record AuthSdkProperties(String jwksUri, String issuer, @DefaultValue List<String> publicPaths) {}
