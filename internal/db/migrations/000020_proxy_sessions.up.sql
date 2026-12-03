CREATE TABLE proxy_sessions (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked BOOLEAN NOT NULL DEFAULT FALSE,
    exit_mesh_ip TEXT,
    exit_proxy_port INT CHECK (exit_proxy_port BETWEEN 1 AND 65535),
    CHECK ((exit_mesh_ip IS NULL) = (exit_proxy_port IS NULL))
);
CREATE INDEX proxy_sessions_expiry ON proxy_sessions(expires_at);

CREATE TABLE proxy_credentials (
    token_hash BYTEA PRIMARY KEY,
    session_id UUID NOT NULL REFERENCES proxy_sessions(id) ON DELETE CASCADE,
    server_id UUID NOT NULL REFERENCES vpn_servers(id) ON DELETE CASCADE,
    audience TEXT NOT NULL CHECK (audience = 'midori-proxy'),
    scope TEXT NOT NULL CHECK (scope = 'proxy:connect'),
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX proxy_credentials_expiry ON proxy_credentials(expires_at);
