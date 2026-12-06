package com.avinash.auth.service.oauth;

import com.avinash.auth.service.config.AuthProperties;
import com.avinash.auth.service.config.AuthProperties.OAuthProvider;
import com.avinash.auth.service.domain.User;
import com.avinash.auth.service.domain.UserIdentity;
import com.avinash.auth.service.error.AuthException;
import com.avinash.auth.service.repository.UserIdentityRepository;
import com.avinash.auth.service.repository.UserRepository;
import com.avinash.auth.service.security.SecretHasher;
import com.avinash.auth.service.token.TokenResponse;
import com.avinash.auth.service.token.TokenService;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.MediaType;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;
import org.springframework.web.util.UriComponentsBuilder;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

/**
 * Generic OAuth2 authorization-code + PKCE client. Any provider is pure config (see application.yml auth.oauth.*).
 * Flow: GET /oauth/{p}/authorize -> provider login -> GET /oauth/{p}/callback?code&state -> our tokens.
 */
@Service
public class OAuthService {

    private static final ParameterizedTypeReference<Map<String, Object>> MAP = new ParameterizedTypeReference<>() {};

    private final AuthProperties props;
    private final OAuthStateStore states;
    private final SecretHasher hasher;
    private final UserRepository users;
    private final UserIdentityRepository identities;
    private final TokenService tokens;
    private final TransactionTemplate tx;
    private final Clock clock;
    private final RestClient http;

    public OAuthService(AuthProperties props, OAuthStateStore states, SecretHasher hasher, UserRepository users,
                        UserIdentityRepository identities, TokenService tokens, TransactionTemplate tx, Clock clock,
                        RestClient.Builder httpBuilder) {
        this.props = props;
        this.states = states;
        this.hasher = hasher;
        this.users = users;
        this.identities = identities;
        this.tokens = tokens;
        this.tx = tx;
        this.clock = clock;
        SimpleClientHttpRequestFactory rf = new SimpleClientHttpRequestFactory();
        rf.setConnectTimeout(Duration.ofSeconds(5));
        rf.setReadTimeout(Duration.ofSeconds(10));
        this.http = httpBuilder.requestFactory(rf).build();
    }

    public URI authorizationUrl(String provider) {
        OAuthProvider cfg = config(provider);
        String state = hasher.randomToken();
        String verifier = hasher.randomToken();
        states.put(state, provider, verifier);
        return UriComponentsBuilder.fromUriString(cfg.authorizationUri())
                .queryParam("response_type", "code")
                .queryParam("client_id", cfg.clientId())
                .queryParam("redirect_uri", cfg.redirectUri())
                .queryParam("scope", String.join(" ", cfg.scopes()))
                .queryParam("state", state)
                .queryParam("code_challenge", s256(verifier))
                .queryParam("code_challenge_method", "S256")
                .encode()
                .build()
                .toUri();
    }

    public TokenResponse callback(String provider, String code, String state, String userAgent, String ip) {
        OAuthProvider cfg = config(provider);
        OAuthStateStore.Pending pending = states.consume(state)
                .filter(p -> p.provider().equals(provider))
                .orElseThrow(() -> AuthException.badRequest("invalid_state", "OAuth state missing or expired"));

        Map<String, Object> info = fetchUserInfo(cfg, exchangeCode(cfg, code, pending.codeVerifier()));
        Object rawId = info.get(cfg.userIdAttribute());
        if (rawId == null) {
            throw AuthException.badRequest("oauth_profile_invalid", "Provider did not return a user id");
        }
        String providerUserId = String.valueOf(rawId);
        String email = info.get(cfg.emailAttribute()) instanceof String s && !s.isBlank()
                ? s.trim().toLowerCase(Locale.ROOT) : null;
        boolean emailVerified = cfg.emailVerifiedAttribute() != null
                && "true".equalsIgnoreCase(String.valueOf(info.get(cfg.emailVerifiedAttribute())));

        User user = tx.execute(status -> resolveUser(provider, providerUserId, email, emailVerified));
        return tokens.issueTokens(user, userAgent, ip);
    }

    /**
     * Existing link -> that user. Otherwise auto-link to an existing account only when BOTH sides have a
     * verified email (prevents pre-registration account takeover). Otherwise create a new user.
     */
    private User resolveUser(String provider, String providerUserId, String email, boolean emailVerified) {
        Instant now = clock.instant();
        Optional<UserIdentity> link = identities.findByProviderAndProviderUserId(provider, providerUserId);
        if (link.isPresent()) {
            return requireActive(users.findById(link.get().getUserId()).orElseThrow(AuthException::invalidCredentials));
        }

        User user;
        Optional<User> byEmail = email == null ? Optional.empty() : users.findByEmail(email);
        if (byEmail.isPresent()) {
            User existing = byEmail.get();
            if (!emailVerified || !existing.isEmailVerified()) {
                throw AuthException.conflict("account_exists",
                        "An account with this email already exists; sign in with it (and verify email) before using " + provider);
            }
            user = requireActive(existing);
        } else {
            user = users.save(User.create(email, null, emailVerified, now));
        }
        identities.save(UserIdentity.create(user.getId(), provider, providerUserId, now));
        return user;
    }

    private String exchangeCode(OAuthProvider cfg, String code, String verifier) {
        MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
        form.add("grant_type", "authorization_code");
        form.add("code", code);
        form.add("redirect_uri", cfg.redirectUri());
        form.add("client_id", cfg.clientId());
        form.add("client_secret", cfg.clientSecret());
        form.add("code_verifier", verifier);
        try {
            Map<String, Object> body = http.post()
                    .uri(cfg.tokenUri())
                    .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                    .accept(MediaType.APPLICATION_JSON)   // GitHub returns form-encoded without this
                    .body(form)
                    .retrieve()
                    .body(MAP);
            if (body == null || !(body.get("access_token") instanceof String token)) {
                throw AuthException.badRequest("oauth_exchange_failed", "Provider did not return an access token");
            }
            return token;
        } catch (RestClientException e) {
            throw AuthException.badRequest("oauth_exchange_failed", "Code exchange with provider failed");
        }
    }

    private Map<String, Object> fetchUserInfo(OAuthProvider cfg, String accessToken) {
        try {
            Map<String, Object> info = http.get()
                    .uri(cfg.userInfoUri())
                    .headers(h -> h.setBearerAuth(accessToken))
                    .accept(MediaType.APPLICATION_JSON)
                    .retrieve()
                    .body(MAP);
            if (info == null) {
                throw AuthException.badRequest("oauth_profile_invalid", "Empty profile from provider");
            }
            return info;
        } catch (RestClientException e) {
            throw AuthException.badRequest("oauth_profile_failed", "Fetching profile from provider failed");
        }
    }

    private OAuthProvider config(String provider) {
        OAuthProvider cfg = props.oauth().get(provider);
        if (cfg == null || !cfg.enabled()) {
            throw AuthException.notFound("unknown_provider", "OAuth provider not configured: " + provider);
        }
        return cfg;
    }

    private static User requireActive(User u) {
        if (!u.isActive()) {
            throw AuthException.inactive();
        }
        return u;
    }

    private static String s256(String verifier) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
