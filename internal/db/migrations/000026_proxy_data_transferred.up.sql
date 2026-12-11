ALTER TABLE proxy_data_usage
    ADD COLUMN unlimited_bytes BIGINT NOT NULL DEFAULT 0 CHECK (unlimited_bytes >= 0);
