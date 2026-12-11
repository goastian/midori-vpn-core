CREATE TABLE proxy_data_usage (
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    period_start DATE NOT NULL,
    used_bytes BIGINT NOT NULL CHECK (used_bytes >= 0),
    PRIMARY KEY (user_id, period_start)
);

CREATE TABLE proxy_plan_onboarding (
    user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    accepted_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
