CREATE TABLE users (
    id              UUID PRIMARY KEY,
    username        VARCHAR(50)  UNIQUE,
    email           VARCHAR(254) UNIQUE,          -- stored lower-cased; NULL allowed for OAuth accounts without email
    phone           VARCHAR(20)  UNIQUE,          -- E.164
    email_verified  BOOLEAN      NOT NULL DEFAULT FALSE,
    phone_verified  BOOLEAN      NOT NULL DEFAULT FALSE,
    status          VARCHAR(20)  NOT NULL,        -- ACTIVE, DISABLED
    created_at      TIMESTAMPTZ  NOT NULL,
    updated_at      TIMESTAMPTZ  NOT NULL
);

CREATE TABLE user_roles (
    user_id  UUID        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    role     VARCHAR(30) NOT NULL,
    PRIMARY KEY (user_id, role)
);

-- Separate from users: OAuth/OTP-only users have no row here.
CREATE TABLE user_credentials (
    user_id          UUID PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    password_hash    VARCHAR(100) NOT NULL,
    failed_attempts  INT          NOT NULL DEFAULT 0,
    locked_until     TIMESTAMPTZ,
    updated_at       TIMESTAMPTZ  NOT NULL
);

-- One row per linked external login (google, github, ...)
CREATE TABLE user_identities (
    id                UUID PRIMARY KEY,
    user_id           UUID         NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    provider          VARCHAR(30)  NOT NULL,
    provider_user_id  VARCHAR(255) NOT NULL,
    created_at        TIMESTAMPTZ  NOT NULL,
    UNIQUE (provider, provider_user_id)
);
CREATE INDEX idx_user_identities_user ON user_identities (user_id);

-- One row per logged-in device. Refresh tokens are stored only as HMAC hashes and rotated on each use.
CREATE TABLE sessions (
    id                           UUID PRIMARY KEY,
    user_id                      UUID        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    refresh_token_hash           VARCHAR(64) NOT NULL UNIQUE,
    previous_refresh_token_hash  VARCHAR(64),         -- for refresh-token reuse detection
    user_agent                   VARCHAR(512),
    ip                           VARCHAR(45),
    created_at                   TIMESTAMPTZ NOT NULL,
    last_used_at                 TIMESTAMPTZ,
    expires_at                   TIMESTAMPTZ NOT NULL,
    revoked_at                   TIMESTAMPTZ
);
CREATE INDEX idx_sessions_user ON sessions (user_id);
CREATE INDEX idx_sessions_prev_hash ON sessions (previous_refresh_token_hash);

-- OTPs for login / password reset. Code stored as HMAC hash.
CREATE TABLE verification_codes (
    id           UUID PRIMARY KEY,
    target       VARCHAR(254) NOT NULL,
    type         VARCHAR(30)  NOT NULL,
    code_hash    VARCHAR(64)  NOT NULL,
    attempts     INT          NOT NULL DEFAULT 0,
    version      BIGINT       NOT NULL DEFAULT 0,
    created_at   TIMESTAMPTZ  NOT NULL,
    expires_at   TIMESTAMPTZ  NOT NULL,
    consumed_at  TIMESTAMPTZ
);
CREATE INDEX idx_verification_codes_lookup ON verification_codes (target, type, created_at DESC);
