# LoginServiceDS — Reusable Auth Framework

Central login/auth service plus a drop-in SDK, so every service in the platform (problems, submissions, contests, …) gets authentication by adding one dependency.

| Module | Role |
|---|---|
| `auth-service` | The only component that knows passwords, OTPs and OAuth secrets. Issues tokens. Owns the auth DB (Postgres). |
| `auth-sdk` | Library for every other service. Verifies access tokens **locally** using auth-service's public keys (JWKS) — no network call per request. |

---

## 1. System overview

```mermaid
flowchart LR
    subgraph Client
        B[Browser / App]
    end

    subgraph AuthService["auth-service"]
        C[Controllers<br/>AuthController · OAuthController · JwksController]
        R[AuthProviderRegistry<br/>PASSWORD · EMAIL_OTP]
        O[OAuthService<br/>generic OAuth2 + PKCE]
        S[OAuthStateStore<br/>state → PKCE verifier]
        T[TokenService<br/>JWT signer + refresh rotation]
        K[SigningKeyProvider<br/>RSA key]
        DB[(Postgres<br/>users · user_credentials<br/>user_identities · sessions<br/>verification_codes)]
    end

    subgraph Providers["OAuth providers"]
        G[Google]
        GH[GitHub]
    end

    subgraph Downstream["Other services"]
        P[problem-service<br/>+ auth-sdk]
        Q[submission-service<br/>+ auth-sdk]
    end

    B -->|login / signup / refresh| C
    C --> R --> DB
    C --> O
    O <--> S
    O <-->|code exchange, userinfo| G
    O <-->|code exchange, userinfo| GH
    O --> DB
    R --> T
    O --> T
    T --> DB
    T --> K
    B -->|Bearer access token| P
    B -->|Bearer access token| Q
    P -. fetch & cache JWKS .-> C
    Q -. fetch & cache JWKS .-> C
```

**Two token types**

| Token | Format | Lifetime | Stored server-side | Verified by |
|---|---|---|---|---|
| Access token | RS256 JWT (`sub`, `sid`, `roles`, `token_use=access`) | 15 min | No | Any service via `auth-sdk` (signature + issuer + expiry) |
| Refresh token | Opaque 256-bit random | 30 days | HMAC hash in `sessions` | auth-service only; rotated on every use |

---

## 2. OAuth login flow (Authorization Code + PKCE)

Providers are pure configuration (`auth.oauth.<name>` in `application.yml`); `OAuthService` has no Google- or GitHub-specific code.

```mermaid
sequenceDiagram
    autonumber
    actor U as User (Browser)
    participant A as auth-service<br/>OAuthController / OAuthService
    participant S as OAuthStateStore
    participant P as Provider<br/>(Google / GitHub)
    participant DB as Postgres
    participant T as TokenService

    U->>A: GET /api/v1/auth/oauth/google/authorize
    A->>A: state = random(256 bit)<br/>verifier = random(256 bit)<br/>challenge = BASE64URL(SHA256(verifier))
    A->>S: put(state → provider, verifier) TTL 10 min
    A-->>U: 302 → provider authorize URL<br/>(client_id, redirect_uri, scope, state, code_challenge, S256)

    U->>P: Sign in & consent
    P-->>U: 302 → /api/v1/auth/oauth/google/callback?code&state

    U->>A: GET /callback?code&state
    A->>S: consume(state) — one-shot, must match provider
    alt state missing / expired / wrong provider
        A-->>U: 400 invalid_state
    end

    A->>P: POST token_uri (code, redirect_uri, client_id, client_secret, code_verifier)
    P-->>A: provider access_token
    A->>P: GET user_info_uri (Bearer provider token)
    P-->>A: { id/sub, email, email_verified }

    A->>DB: find user_identities(provider, provider_user_id)
    alt identity already linked
        DB-->>A: user
    else email matches existing user
        Note over A,DB: Link ONLY if provider email verified<br/>AND existing account email verified<br/>else 409 account_exists
        A->>DB: insert user_identities
    else new person
        A->>DB: insert users (+ user_identities)
    end

    A->>T: issueTokens(user, user-agent, ip)
    T->>DB: insert sessions (HMAC(refresh_token))
    T-->>A: access JWT + refresh token
    A-->>U: 200 { access_token, refresh_token, token_type, expires_in }
```

### Why each step exists

| Step | Protects against |
|---|---|
| `state` (random, one-shot, 10 min TTL) | CSRF / login-forced-into-attacker-account |
| PKCE `code_verifier` / `code_challenge` | Stolen authorization code being redeemed by someone else |
| Code exchange is server-to-server with `client_secret` | Secret never reaches the browser |
| Auto-link only when **both** emails are verified | Pre-registration takeover (attacker signs up with victim's email, waits for victim's Google login) |
| Provider token used once, then discarded | We never store Google/GitHub tokens |

### Provider differences (handled by config)

| | Google | GitHub |
|---|---|---|
| User id attribute | `sub` | `id` |
| Email verified flag | `email_verified` | none → treated as unverified (never auto-links) |
| Token endpoint quirk | JSON by default | needs `Accept: application/json` (sent always) |

Adding a provider (e.g. Microsoft) = new block under `auth.oauth` with its URIs and attribute names. No code change.

---

## 3. After login: calling other services

```mermaid
sequenceDiagram
    autonumber
    actor U as Client
    participant X as problem-service<br/>(auth-sdk AuthFilter)
    participant A as auth-service

    X->>A: GET /.well-known/jwks.json (first request / unknown kid, then cached)
    U->>X: GET /api/v1/problems  Authorization: Bearer <JWT>
    X->>X: verify RS256 signature (kid), iss, exp, token_use
    alt valid
        X->>X: AuthContext.current() = {userId, sessionId, roles}
        X-->>U: 200
    else invalid / missing
        X-->>U: 401 invalid_token
    end
```

Note: downstream services don't see logouts until the access token expires (≤ 15 min). auth-service's own `/me` additionally checks the session row.

## 4. Refresh & logout

```mermaid
sequenceDiagram
    autonumber
    actor U as Client
    participant A as auth-service (TokenService)
    participant DB as sessions

    U->>A: POST /token/refresh { refresh_token: R1 }
    A->>DB: SELECT … WHERE refresh_token_hash = HMAC(R1) FOR UPDATE
    A->>DB: previous_hash = HMAC(R1), refresh_token_hash = HMAC(R2)
    A-->>U: new access JWT + R2

    U->>A: POST /token/refresh { R1 }  (replay)
    A->>DB: no current match, but matches previous_hash
    A->>DB: revoked_at = now  (whole session killed)
    A-->>U: 401 invalid_token
```

`POST /logout` revokes the current session; `/logout-all` and password reset revoke every session of the user.

---

## 5. Integrating a new service

```xml
<dependency>
  <groupId>com.avinash.auth</groupId>
  <artifactId>auth-sdk</artifactId>
</dependency>
```

```yaml
auth:
  sdk:
    jwks-uri: http://auth-service:8080/.well-known/jwks.json
    issuer: http://auth-service:8080
    public-paths: [/health, /api/v1/problems/public/**]
```

```java
AuthPrincipal me = AuthContext.require();   // userId, sessionId, roles
```

## 6. Running locally

```bash
docker compose up -d                          # Postgres
mvn verify
GOOGLE_CLIENT_ID=... GOOGLE_CLIENT_SECRET=... \
  mvn -pl auth-service spring-boot:run
# open http://localhost:8080/api/v1/auth/oauth/google/authorize
```

Register redirect URI `http://localhost:8080/api/v1/auth/oauth/google/callback` in the Google console (GitHub: `/oauth/github/callback`). A provider with an empty client id is disabled.

## 7. Known gaps

- `OAuthStateStore` is in-memory → single instance only; move to shared cache (meta-cortex/Redis) before scaling out.
- Callback returns JSON; a web frontend will need a redirect + one-time-code handoff.
- No "link provider to my logged-in account" endpoint yet.
- No per-IP rate limiting; OTP sender only logs codes (dev).
