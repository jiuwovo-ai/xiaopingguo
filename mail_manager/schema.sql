CREATE TABLE IF NOT EXISTS accounts (
    id BIGSERIAL PRIMARY KEY,
    email TEXT NOT NULL,
    email_normalized TEXT NOT NULL UNIQUE,
    password_ciphertext TEXT NOT NULL,
    client_id TEXT NOT NULL,
    refresh_token_ciphertext TEXT NOT NULL,
    refresh_lease_token TEXT,
    refresh_lease_expires_at TIMESTAMP WITH TIME ZONE,
    last_refresh_time TIMESTAMP WITH TIME ZONE,
    bound BOOLEAN NOT NULL DEFAULT FALSE,
    bound_at TIMESTAMP WITH TIME ZONE,
    token_valid BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CHECK (length(trim(email)) > 0),
    CHECK (length(trim(email_normalized)) > 0),
    CHECK (length(trim(client_id)) > 0)
);

CREATE INDEX IF NOT EXISTS accounts_status_idx
    ON accounts (bound, token_valid);

ALTER TABLE accounts
    ADD COLUMN IF NOT EXISTS refresh_lease_token TEXT;

ALTER TABLE accounts
    ADD COLUMN IF NOT EXISTS refresh_lease_expires_at TIMESTAMP WITH TIME ZONE;

CREATE INDEX IF NOT EXISTS accounts_refresh_lease_expires_at_idx
    ON accounts (refresh_lease_expires_at)
    WHERE refresh_lease_token IS NOT NULL;

CREATE TABLE IF NOT EXISTS auth_sessions (
    session_hash TEXT PRIMARY KEY,
    csrf_hash CHAR(64) NOT NULL,
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CHECK (length(trim(session_hash)) > 0),
    CHECK (expires_at > created_at)
);

CREATE INDEX IF NOT EXISTS auth_sessions_expires_at_idx
    ON auth_sessions (expires_at);

CREATE TABLE IF NOT EXISTS login_failures (
    client_key TEXT PRIMARY KEY,
    failure_count INTEGER NOT NULL DEFAULT 0,
    locked_until TIMESTAMP WITH TIME ZONE,
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CHECK (length(trim(client_key)) > 0),
    CHECK (failure_count >= 0)
);

CREATE INDEX IF NOT EXISTS login_failures_locked_until_idx
    ON login_failures (locked_until)
    WHERE locked_until IS NOT NULL;

CREATE INDEX IF NOT EXISTS login_failures_updated_at_idx
    ON login_failures (updated_at);
