CREATE TABLE proxy_data_policy (
    singleton BOOLEAN PRIMARY KEY CHECK (singleton),
    free_limit_bytes BIGINT NOT NULL CHECK (free_limit_bytes BETWEEN 1 AND 1000000000000000)
);

INSERT INTO proxy_data_policy (singleton, free_limit_bytes) VALUES (TRUE, 2000000000);

CREATE TABLE proxy_data_promotions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID REFERENCES users(id) ON DELETE CASCADE,
    starts_at TIMESTAMPTZ NOT NULL,
    ends_at TIMESTAMPTZ NOT NULL CHECK (ends_at > starts_at),
    extra_bytes BIGINT NOT NULL CHECK (extra_bytes BETWEEN 0 AND 1000000000000000),
    note TEXT NOT NULL DEFAULT '' CHECK (char_length(note) <= 240),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at TIMESTAMPTZ
);

CREATE INDEX proxy_data_promotions_user ON proxy_data_promotions (user_id, created_at DESC);
CREATE INDEX proxy_data_promotions_current ON proxy_data_promotions (user_id, ends_at, starts_at) WHERE revoked_at IS NULL;
