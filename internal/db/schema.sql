-- Midori VPN v2.0.0 Canonical Consolidated PostgreSQL Schema
-- Generated from migrations 000001 - 000023

BEGIN;

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- ============================================================
-- Table: users
-- ============================================================
CREATE TABLE IF NOT EXISTS users (
    id             UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    authentik_uid  TEXT        NOT NULL UNIQUE,
    email          TEXT        NOT NULL DEFAULT '',
    display_name   TEXT        NOT NULL DEFAULT '',
    groups         TEXT[]      NOT NULL DEFAULT '{}',
    is_banned      BOOLEAN     NOT NULL DEFAULT FALSE,
    banned_at      TIMESTAMPTZ,
    ban_reason     TEXT        NOT NULL DEFAULT '',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_users_admin_state_created
    ON users (is_banned, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_users_admin_email
    ON users (lower(email) text_pattern_ops, id);
CREATE INDEX IF NOT EXISTS idx_users_admin_display_name
    ON users (lower(display_name) text_pattern_ops, id);
CREATE INDEX IF NOT EXISTS idx_users_admin_authentik_uid
    ON users (lower(authentik_uid) text_pattern_ops, id);

-- ============================================================
-- Tables: clusters, Core nodes and desired/observed state
-- ============================================================
CREATE TABLE IF NOT EXISTS clusters (
    id              UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    name            TEXT        NOT NULL,
    region          TEXT        NOT NULL,
    state           TEXT        NOT NULL DEFAULT 'inactive',
    policy_labels   JSONB       NOT NULL DEFAULT '{}'::JSONB,
    is_principal    BOOLEAN     NOT NULL DEFAULT FALSE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_clusters_name CHECK (length(name) BETWEEN 1 AND 64),
    CONSTRAINT chk_clusters_region CHECK (length(region) BETWEEN 1 AND 64),
    CONSTRAINT chk_clusters_state CHECK (state IN ('enrolling', 'inactive', 'active', 'draining', 'revoked', 'retired')),
    CONSTRAINT chk_clusters_policy_labels CHECK (jsonb_typeof(policy_labels) = 'object'),
    CONSTRAINT chk_clusters_timestamps CHECK (updated_at >= created_at)
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_clusters_name_ci ON clusters (lower(name));
CREATE UNIQUE INDEX IF NOT EXISTS uq_clusters_principal ON clusters (is_principal) WHERE is_principal = TRUE;
CREATE INDEX IF NOT EXISTS idx_clusters_region_state ON clusters (region, state);

CREATE TABLE IF NOT EXISTS core_nodes (
    id                  UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    cluster_id          UUID        NOT NULL REFERENCES clusters(id) ON DELETE RESTRICT,
    name                TEXT        NOT NULL,
    management_host     TEXT        NOT NULL,
    state               TEXT        NOT NULL DEFAULT 'enrolling',
    core_version        TEXT        NOT NULL DEFAULT '',
    identity_public_key BYTEA,
    enrolled_at         TIMESTAMPTZ,
    last_seen_at        TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_core_nodes_cluster_name UNIQUE (cluster_id, name),
    CONSTRAINT chk_core_nodes_name CHECK (name ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'),
    CONSTRAINT chk_core_nodes_management_host CHECK (
        length(management_host) BETWEEN 1 AND 253 AND management_host !~ '[[:space:]/?#@]'
    ),
    CONSTRAINT chk_core_nodes_state CHECK (state IN ('enrolling', 'inactive', 'active', 'draining', 'revoked', 'retired')),
    CONSTRAINT chk_core_nodes_version CHECK (length(core_version) <= 64),
    CONSTRAINT chk_core_nodes_identity_key CHECK (
        identity_public_key IS NULL OR octet_length(identity_public_key) = 32
    ),
    CONSTRAINT chk_core_nodes_enrollment_pair CHECK (
        (identity_public_key IS NULL AND enrolled_at IS NULL)
        OR (identity_public_key IS NOT NULL AND enrolled_at IS NOT NULL)
    ),
    CONSTRAINT chk_core_nodes_enrollment_order CHECK (
        enrolled_at IS NULL OR enrolled_at >= created_at
    ),
    CONSTRAINT chk_core_nodes_seen_order CHECK (last_seen_at IS NULL OR last_seen_at >= created_at),
    CONSTRAINT chk_core_nodes_timestamps CHECK (updated_at >= created_at)
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_core_nodes_management_host_ci ON core_nodes (lower(management_host));
CREATE UNIQUE INDEX IF NOT EXISTS uq_core_nodes_identity_public_key
    ON core_nodes (identity_public_key)
    WHERE identity_public_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_core_nodes_cluster_state ON core_nodes (cluster_id, state);
CREATE INDEX IF NOT EXISTS idx_core_nodes_last_seen ON core_nodes (last_seen_at DESC) WHERE last_seen_at IS NOT NULL;

CREATE TABLE IF NOT EXISTS node_enrollment_tokens (
    id              UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    node_id         UUID        NOT NULL REFERENCES core_nodes(id) ON DELETE RESTRICT,
    token_hash      BYTEA       NOT NULL,
    expires_at      TIMESTAMPTZ NOT NULL,
    used_at         TIMESTAMPTZ,
    revoked_at      TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_node_enrollment_tokens_hash UNIQUE (token_hash),
    CONSTRAINT chk_node_enrollment_tokens_hash CHECK (octet_length(token_hash) = 32),
    CONSTRAINT chk_node_enrollment_tokens_expiry CHECK (expires_at > created_at),
    CONSTRAINT chk_node_enrollment_tokens_terminal CHECK (NOT (used_at IS NOT NULL AND revoked_at IS NOT NULL)),
    CONSTRAINT chk_node_enrollment_tokens_used_order CHECK (used_at IS NULL OR used_at >= created_at),
    CONSTRAINT chk_node_enrollment_tokens_revoked_order CHECK (revoked_at IS NULL OR revoked_at >= created_at)
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_node_enrollment_tokens_live_node
    ON node_enrollment_tokens (node_id) WHERE used_at IS NULL AND revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_node_enrollment_tokens_expiry
    ON node_enrollment_tokens (expires_at) WHERE used_at IS NULL AND revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS desired_revisions (
    id                      UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    node_id                 UUID        NOT NULL REFERENCES core_nodes(id) ON DELETE RESTRICT,
    revision                BIGINT      NOT NULL,
    previous_revision       BIGINT,
    schema_version          INTEGER     NOT NULL,
    minimum_core_version    TEXT        NOT NULL,
    payload                 JSONB       NOT NULL,
    payload_sha256          BYTEA       NOT NULL,
    signature               BYTEA       NOT NULL,
    signing_key_id          TEXT        NOT NULL,
    issued_at               TIMESTAMPTZ NOT NULL,
    expires_at              TIMESTAMPTZ NOT NULL,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_desired_revisions_node_revision UNIQUE (node_id, revision),
    CONSTRAINT fk_desired_revisions_previous
        FOREIGN KEY (node_id, previous_revision)
        REFERENCES desired_revisions(node_id, revision) ON DELETE RESTRICT,
    CONSTRAINT chk_desired_revisions_revision CHECK (revision >= 1),
    CONSTRAINT chk_desired_revisions_previous CHECK (
        (revision = 1 AND previous_revision IS NULL)
        OR (revision > 1 AND previous_revision IS NOT NULL AND previous_revision < revision)
    ),
    CONSTRAINT chk_desired_revisions_schema CHECK (schema_version >= 1),
    CONSTRAINT chk_desired_revisions_minimum_version CHECK (length(minimum_core_version) BETWEEN 1 AND 64),
    CONSTRAINT chk_desired_revisions_payload CHECK (jsonb_typeof(payload) = 'object'),
    CONSTRAINT chk_desired_revisions_digest CHECK (octet_length(payload_sha256) = 32),
    CONSTRAINT chk_desired_revisions_signature CHECK (octet_length(signature) = 64),
    CONSTRAINT chk_desired_revisions_signing_key CHECK (length(signing_key_id) BETWEEN 1 AND 128),
    CONSTRAINT chk_desired_revisions_expiry CHECK (expires_at > issued_at)
);
CREATE INDEX IF NOT EXISTS idx_desired_revisions_node_latest ON desired_revisions (node_id, revision DESC);
CREATE INDEX IF NOT EXISTS idx_desired_revisions_expiry ON desired_revisions (expires_at);

CREATE TABLE IF NOT EXISTS node_observations (
    id                  UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    node_id             UUID        NOT NULL REFERENCES core_nodes(id) ON DELETE RESTRICT,
    applied_revision    BIGINT,
    core_version        TEXT        NOT NULL,
    health_status       TEXT        NOT NULL,
    version_compatible  BOOLEAN     NOT NULL DEFAULT FALSE,
    current_peers       INTEGER     NOT NULL DEFAULT 0,
    max_peers           INTEGER     NOT NULL DEFAULT 0,
    transport_states    JSONB       NOT NULL DEFAULT '{}'::JSONB,
    last_error_code     TEXT        NOT NULL DEFAULT '',
    reported_at         TIMESTAMPTZ NOT NULL,
    received_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT fk_node_observations_revision
        FOREIGN KEY (node_id, applied_revision) REFERENCES desired_revisions(node_id, revision) ON DELETE RESTRICT,
    CONSTRAINT chk_node_observations_version CHECK (length(core_version) BETWEEN 1 AND 64),
    CONSTRAINT chk_node_observations_health CHECK (health_status IN ('unknown', 'healthy', 'degraded', 'error')),
    CONSTRAINT chk_node_observations_capacity CHECK (current_peers >= 0 AND max_peers >= 0 AND current_peers <= max_peers),
    CONSTRAINT chk_node_observations_transports CHECK (jsonb_typeof(transport_states) = 'object'),
    CONSTRAINT chk_node_observations_error_code CHECK (last_error_code = '' OR last_error_code ~ '^[a-z0-9_]{1,64}$')
);
CREATE INDEX IF NOT EXISTS idx_node_observations_node_latest
    ON node_observations (node_id, received_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_node_observations_health ON node_observations (health_status, received_at DESC);

-- ============================================================
-- Table: vpn_servers
-- ============================================================
CREATE TABLE IF NOT EXISTS vpn_servers (
    id             UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    node_id        UUID        REFERENCES core_nodes(id) ON DELETE RESTRICT,
    legacy_node_unbound BOOLEAN NOT NULL DEFAULT FALSE,
    name           TEXT        NOT NULL,
    host           TEXT        NOT NULL,
    probe_url      TEXT        NOT NULL DEFAULT '',
    endpoint       TEXT        NOT NULL DEFAULT '',
    port           INTEGER     NOT NULL DEFAULT 443,
    wg_port        INTEGER     NOT NULL DEFAULT 51820,
    public_key     TEXT        NOT NULL DEFAULT '',
    location       TEXT        NOT NULL DEFAULT '',
    country_code   TEXT        NOT NULL DEFAULT '',
    max_peers      INTEGER     NOT NULL DEFAULT 100,
    current_peers  INTEGER     NOT NULL DEFAULT 0,
    is_active      BOOLEAN     NOT NULL DEFAULT TRUE,
    draining_at    TIMESTAMPTZ,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_vpn_servers_node_binding CHECK (NOT (node_id IS NOT NULL AND legacy_node_unbound = TRUE)),
    CONSTRAINT chk_vpn_servers_probe_url CHECK (
        probe_url = ''
        OR (
            position('@' IN probe_url) = 0
            AND probe_url ~ '^https://[^/?#[:space:]]+(/\.well-known/midorivpn/edge-health)$'
        )
    )
);

CREATE INDEX IF NOT EXISTS idx_vpn_servers_active ON vpn_servers (is_active) WHERE is_active = TRUE;
CREATE INDEX IF NOT EXISTS idx_vpn_servers_country_active ON vpn_servers (country_code, is_active) WHERE is_active = TRUE;
CREATE UNIQUE INDEX IF NOT EXISTS uq_vpn_servers_node ON vpn_servers (node_id) WHERE node_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_vpn_servers_legacy_unbound
    ON vpn_servers (legacy_node_unbound) WHERE legacy_node_unbound = TRUE;
CREATE INDEX IF NOT EXISTS idx_vpn_servers_admin_state_created
    ON vpn_servers (is_active, (draining_at IS NOT NULL), created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_vpn_servers_admin_name
    ON vpn_servers (lower(name) text_pattern_ops, id);
CREATE INDEX IF NOT EXISTS idx_vpn_servers_admin_host
    ON vpn_servers (lower(host) text_pattern_ops, id);
CREATE INDEX IF NOT EXISTS idx_vpn_servers_admin_location
    ON vpn_servers (lower(location) text_pattern_ops, id);
CREATE INDEX IF NOT EXISTS idx_vpn_servers_admin_country
    ON vpn_servers (lower(country_code) text_pattern_ops, id);

-- ============================================================
-- Table: vpn_server_transports
-- ============================================================
CREATE TABLE IF NOT EXISTS vpn_server_transports (
    server_id       UUID        NOT NULL REFERENCES vpn_servers(id) ON DELETE CASCADE,
    protocol        TEXT        NOT NULL,
    endpoint        TEXT        NOT NULL,
    port            INTEGER     NOT NULL CHECK (port BETWEEN 1 AND 65535),
    enabled         BOOLEAN     NOT NULL DEFAULT FALSE,
    priority        INTEGER     NOT NULL DEFAULT 0,
    health_status   TEXT        NOT NULL DEFAULT 'unknown'
                                CHECK (health_status IN ('unknown', 'healthy', 'degraded', 'disabled')),
    metadata        JSONB       NOT NULL DEFAULT '{}'::JSONB,
    last_checked_at TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (server_id, protocol),
    CONSTRAINT chk_vpn_server_transports_protocol
        CHECK (protocol IN ('wireguard', 'wss', 'masque', 'openvpn', 'ikev2', 'proxy'))
);

CREATE INDEX IF NOT EXISTS idx_vpn_server_transports_enabled
    ON vpn_server_transports (protocol, priority DESC)
    WHERE enabled = TRUE;

CREATE FUNCTION vpn_server_placement_eligible(
    requested_server_id UUID,
    requested_protocol TEXT,
    freshness INTERVAL DEFAULT INTERVAL '90 seconds',
    capacity_required BOOLEAN DEFAULT TRUE
) RETURNS BOOLEAN
LANGUAGE SQL
STABLE
PARALLEL SAFE
SET search_path = pg_catalog, public
AS $$
    SELECT COALESCE((
        SELECT
            server.is_active
            AND (NOT capacity_required OR server.current_peers < server.max_peers)
            AND (
                server.legacy_node_unbound
                OR (
                    server.node_id IS NOT NULL
                    AND cluster.state = 'active'
                    AND node.state = 'active'
                    AND node.core_version <> ''
                    AND node.last_seen_at >= CURRENT_TIMESTAMP - freshness
                    AND desired.revision IS NOT NULL
                    AND desired.expires_at > CURRENT_TIMESTAMP
                    AND observation.id IS NOT NULL
                    AND observation.received_at >= CURRENT_TIMESTAMP - freshness
                    AND observation.health_status = 'healthy'
                    AND observation.version_compatible = TRUE
                    AND observation.core_version = node.core_version
                    AND observation.applied_revision = desired.revision
                    AND (NOT capacity_required OR observation.current_peers < observation.max_peers)
                    AND EXISTS (
                        SELECT 1
                        FROM vpn_server_transports transport
                        WHERE transport.server_id = server.id
                          AND (requested_protocol IS NULL OR transport.protocol = requested_protocol)
                          AND transport.enabled = TRUE
                          AND transport.health_status = 'healthy'
                          AND transport.last_checked_at >= CURRENT_TIMESTAMP - freshness
                          AND desired.payload @> jsonb_build_object(
                              'transports', jsonb_build_array(jsonb_build_object(
                                  'protocol', transport.protocol,
                                  'enabled', TRUE
                              ))
                          )
                          AND (
                              transport.protocol NOT IN ('openvpn', 'ikev2')
                              OR transport.metadata @> '{"certified": true}'::JSONB
                          )
                    )
                )
            )
        FROM vpn_servers server
        LEFT JOIN core_nodes node ON node.id = server.node_id
        LEFT JOIN clusters cluster ON cluster.id = node.cluster_id
        LEFT JOIN LATERAL (
            SELECT revision, expires_at, payload
            FROM desired_revisions
            WHERE node_id = node.id
            ORDER BY revision DESC
            LIMIT 1
        ) desired ON TRUE
        LEFT JOIN LATERAL (
            SELECT id, applied_revision, core_version, health_status,
                   version_compatible, current_peers, max_peers,
                   transport_states, received_at
            FROM node_observations
            WHERE node_id = node.id
            ORDER BY received_at DESC, id DESC
            LIMIT 1
        ) observation ON TRUE
        WHERE server.id = requested_server_id
          AND freshness > INTERVAL '0 seconds'
    ), FALSE)
$$;

COMMENT ON FUNCTION vpn_server_placement_eligible(UUID, TEXT, INTERVAL, BOOLEAN) IS
    'Fail-closed placement using signed node health and centrally certified transport state; legacy_node_unbound is a temporary rollout exception';

-- ============================================================
-- Table: devices
-- ============================================================
CREATE TABLE IF NOT EXISTS devices (
    id                  UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id             UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    client_instance_id  UUID,
    reported_name       TEXT        NOT NULL,
    alias               TEXT,
    device_type         TEXT        NOT NULL,
    adapter_reference   TEXT,
    first_seen_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at          TIMESTAMPTZ,
    CONSTRAINT uq_devices_user_client_instance UNIQUE (user_id, client_instance_id),
    CONSTRAINT uq_devices_id_user UNIQUE (id, user_id),
    CONSTRAINT chk_devices_reported_name CHECK (length(reported_name) BETWEEN 1 AND 64),
    CONSTRAINT chk_devices_alias CHECK (alias IS NULL OR length(alias) BETWEEN 1 AND 64),
    CONSTRAINT chk_devices_type CHECK (device_type IN ('desktop', 'extension', 'manual', 'mobile')),
    CONSTRAINT chk_devices_adapter_reference CHECK (
        adapter_reference IS NULL OR adapter_reference ~ '^net-v1:[A-Za-z0-9_-]{43}$'
    ),
    CONSTRAINT chk_devices_seen_order CHECK (last_seen_at >= first_seen_at),
    CONSTRAINT chk_devices_revoked_order CHECK (revoked_at IS NULL OR revoked_at >= first_seen_at)
);

CREATE INDEX IF NOT EXISTS idx_devices_user_last_seen ON devices (user_id, last_seen_at DESC);
CREATE INDEX IF NOT EXISTS idx_devices_adapter_reference ON devices (adapter_reference) WHERE adapter_reference IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_devices_user_active ON devices (user_id, device_type) WHERE revoked_at IS NULL;

-- ============================================================
-- Table: peers
-- ============================================================
CREATE TABLE IF NOT EXISTS peers (
    id             UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id        UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    server_id      UUID        NOT NULL REFERENCES vpn_servers(id) ON DELETE CASCADE,
    public_key     TEXT        NOT NULL,
    preshared_key  TEXT        NOT NULL DEFAULT '',
    preshared_key_ciphertext BYTEA,
    preshared_key_version SMALLINT,
    assigned_ip    TEXT        NOT NULL,
    is_active      BOOLEAN     NOT NULL DEFAULT TRUE,
    device_name    TEXT        NOT NULL DEFAULT '',
    device_id      UUID,
    last_handshake TIMESTAMPTZ,
    bytes_sent     BIGINT      NOT NULL DEFAULT 0,
    bytes_received BIGINT      NOT NULL DEFAULT 0,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at     TIMESTAMPTZ,
    CONSTRAINT fk_peers_device_owner
        FOREIGN KEY (device_id, user_id) REFERENCES devices(id, user_id)
        DEFERRABLE INITIALLY DEFERRED,
    CONSTRAINT chk_peers_active_device CHECK (is_active = FALSE OR device_id IS NOT NULL),
    CONSTRAINT chk_peers_preshared_key_encryption CHECK (
        (preshared_key_ciphertext IS NULL AND preshared_key_version IS NULL)
        OR (preshared_key_ciphertext IS NOT NULL AND preshared_key_version = 1 AND octet_length(preshared_key_ciphertext) >= 40)
    ),
    CONSTRAINT chk_peers_preshared_key_single_representation CHECK (
        preshared_key = '' OR preshared_key_ciphertext IS NULL
    )
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_peers_active_server_assigned_ip ON peers (server_id, assigned_ip) WHERE is_active = TRUE;
CREATE INDEX IF NOT EXISTS idx_peers_public_key ON peers (public_key);
CREATE INDEX IF NOT EXISTS idx_peers_is_active ON peers (is_active) WHERE is_active = TRUE;
CREATE INDEX IF NOT EXISTS idx_peers_assigned_ip ON peers (assigned_ip);
CREATE INDEX IF NOT EXISTS idx_peers_created_at ON peers (created_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS uq_peers_active_device ON peers (device_id) WHERE is_active = TRUE AND device_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_peers_device_created ON peers (device_id, created_at DESC) WHERE device_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_peers_user_active ON peers (user_id) WHERE is_active = TRUE;
CREATE INDEX IF NOT EXISTS idx_peers_user_created ON peers (user_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_peers_server_active ON peers (server_id) WHERE is_active = TRUE;
CREATE INDEX IF NOT EXISTS idx_peers_admin_state_created
    ON peers (is_active, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_peers_admin_device_name
    ON peers (lower(device_name) text_pattern_ops, id);
CREATE INDEX IF NOT EXISTS idx_peers_admin_assigned_ip
    ON peers (assigned_ip text_pattern_ops, id);
CREATE INDEX IF NOT EXISTS idx_peers_admin_last_handshake
    ON peers (last_handshake DESC NULLS LAST, id DESC);
CREATE INDEX IF NOT EXISTS idx_peers_admin_traffic
    ON peers ((bytes_sent + bytes_received) DESC, id DESC);

-- ============================================================
-- Table: peer_operations
-- ============================================================
CREATE TABLE IF NOT EXISTS peer_operations (
    id                  UUID        PRIMARY KEY,
    action              TEXT        NOT NULL CHECK (action IN ('connect', 'replace', 'disconnect')),
    state               TEXT        NOT NULL CHECK (state IN ('pending', 'core_applied', 'completed', 'cleanup_pending', 'failed')),
    user_id             UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_id           UUID        NOT NULL,
    server_id           UUID        NOT NULL REFERENCES vpn_servers(id) ON DELETE CASCADE,
    public_key          TEXT        NOT NULL CHECK (public_key ~ '^[A-Za-z0-9+/]{43}=$'),
    connection_reason   TEXT        NOT NULL DEFAULT 'user'
                                CHECK (connection_reason IN ('user', 'automatic_failover')),
    preshared_key       TEXT        NOT NULL DEFAULT '',
    preshared_key_ciphertext BYTEA,
    preshared_key_version SMALLINT,
    pq_kem_ciphertext   TEXT        NOT NULL DEFAULT '',
    previous_peer_id    UUID        REFERENCES peers(id) ON DELETE SET NULL,
    previous_operation_id UUID,
    assigned_ip         TEXT,
    capacity_reserved   BOOLEAN     NOT NULL DEFAULT FALSE,
    attempts            INTEGER     NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    last_error          TEXT        NOT NULL DEFAULT '' CHECK (length(last_error) <= 1024),
    core_applied_at     TIMESTAMPTZ,
    completed_at        TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT fk_peer_operations_device_owner
        FOREIGN KEY (device_id, user_id) REFERENCES devices(id, user_id)
        DEFERRABLE INITIALLY DEFERRED,
    CONSTRAINT chk_peer_operations_applied_data CHECK (
        state NOT IN ('core_applied', 'completed', 'cleanup_pending')
        OR (assigned_ip IS NOT NULL AND core_applied_at IS NOT NULL)
    ),
    CONSTRAINT chk_peer_operations_completion CHECK (
        state NOT IN ('completed', 'cleanup_pending') OR completed_at IS NOT NULL
    ),
    CONSTRAINT chk_peer_operations_preshared_key_encryption CHECK (
        (preshared_key_ciphertext IS NULL AND preshared_key_version IS NULL)
        OR (preshared_key_ciphertext IS NOT NULL AND preshared_key_version = 1 AND octet_length(preshared_key_ciphertext) >= 40)
    ),
    CONSTRAINT chk_peer_operations_preshared_key_single_representation CHECK (
        preshared_key = '' OR preshared_key_ciphertext IS NULL
    )
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_peer_operations_live_device
    ON peer_operations (device_id) WHERE state IN ('pending', 'core_applied', 'cleanup_pending');
CREATE UNIQUE INDEX IF NOT EXISTS uq_peer_operations_live_key
    ON peer_operations (public_key) WHERE state IN ('pending', 'core_applied', 'cleanup_pending');
CREATE INDEX IF NOT EXISTS idx_peer_operations_state_updated ON peer_operations (state, updated_at);
CREATE INDEX IF NOT EXISTS idx_peer_operations_user_created ON peer_operations (user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_peer_operations_server_state ON peer_operations (server_id, state);
CREATE INDEX IF NOT EXISTS idx_peer_operations_user_live
    ON peer_operations (user_id) WHERE state IN ('pending', 'core_applied', 'cleanup_pending');
CREATE INDEX IF NOT EXISTS idx_peer_operations_previous_peer_live
    ON peer_operations (previous_peer_id)
    WHERE previous_peer_id IS NOT NULL
      AND state IN ('pending', 'core_applied', 'cleanup_pending');

ALTER TABLE peers
    ADD COLUMN provision_operation_id UUID,
    ADD CONSTRAINT fk_peers_provision_operation
        FOREIGN KEY (provision_operation_id) REFERENCES peer_operations(id)
        DEFERRABLE INITIALLY DEFERRED;
CREATE UNIQUE INDEX IF NOT EXISTS uq_peers_provision_operation
    ON peers (provision_operation_id) WHERE provision_operation_id IS NOT NULL;

CREATE FUNCTION prevent_delete_with_live_peer_operation()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
    IF TG_TABLE_NAME = 'users' AND EXISTS (
        SELECT 1 FROM peer_operations WHERE user_id = OLD.id
        AND state IN ('pending', 'core_applied', 'cleanup_pending')
    ) THEN
        RAISE EXCEPTION 'user has a pending peer operation' USING ERRCODE = '55000';
    ELSIF TG_TABLE_NAME = 'devices' AND EXISTS (
        SELECT 1 FROM peer_operations WHERE device_id = OLD.id
        AND state IN ('pending', 'core_applied', 'cleanup_pending')
    ) THEN
        RAISE EXCEPTION 'device has a pending peer operation' USING ERRCODE = '55000';
    ELSIF TG_TABLE_NAME = 'vpn_servers' AND EXISTS (
        SELECT 1 FROM peer_operations WHERE server_id = OLD.id
        AND state IN ('pending', 'core_applied', 'cleanup_pending')
    ) THEN
        RAISE EXCEPTION 'server has a pending peer operation' USING ERRCODE = '55000';
    END IF;
    RETURN OLD;
END;
$$;

CREATE TRIGGER trg_users_live_peer_operation BEFORE DELETE ON users
    FOR EACH ROW EXECUTE FUNCTION prevent_delete_with_live_peer_operation();
CREATE TRIGGER trg_devices_live_peer_operation BEFORE DELETE ON devices
    FOR EACH ROW EXECUTE FUNCTION prevent_delete_with_live_peer_operation();
CREATE TRIGGER trg_servers_live_peer_operation BEFORE DELETE ON vpn_servers
    FOR EACH ROW EXECUTE FUNCTION prevent_delete_with_live_peer_operation();

-- ============================================================
-- Table: device_certificates
-- ============================================================
CREATE TABLE IF NOT EXISTS device_certificates (
    id                  UUID        PRIMARY KEY,
    user_id             UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    server_id           UUID        NOT NULL REFERENCES vpn_servers(id) ON DELETE CASCADE,
    device_name         TEXT        NOT NULL,
    device_id           UUID,
    serial_number       TEXT        NOT NULL UNIQUE,
    certificate_pem     TEXT        NOT NULL,
    public_key_sha256   TEXT        NOT NULL,
    not_before          TIMESTAMPTZ NOT NULL,
    not_after           TIMESTAMPTZ NOT NULL,
    revoked_at          TIMESTAMPTZ,
    revocation_reason   TEXT        NOT NULL DEFAULT '',
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (length(device_name) BETWEEN 1 AND 64),
    CHECK (length(serial_number) BETWEEN 2 AND 64),
    CHECK (length(public_key_sha256) = 64),
    CHECK (not_after > not_before),
    CONSTRAINT fk_device_certificates_device_owner
        FOREIGN KEY (device_id, user_id) REFERENCES devices(id, user_id)
        DEFERRABLE INITIALLY DEFERRED,
    CONSTRAINT chk_device_certificates_current_device
        CHECK (revoked_at IS NOT NULL OR device_id IS NOT NULL)
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_device_certificates_active_device_id
    ON device_certificates (device_id, server_id)
    WHERE revoked_at IS NULL AND device_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_device_certificates_user_created
    ON device_certificates (user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_device_certificates_active_expiry
    ON device_certificates (not_after)
    WHERE revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_device_certificates_revoked
    ON device_certificates (revoked_at)
    WHERE revoked_at IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_device_certificates_device_created
    ON device_certificates (device_id, created_at DESC)
    WHERE device_id IS NOT NULL;

-- ============================================================
-- Table: mesh_networks
-- ============================================================
CREATE TABLE IF NOT EXISTS mesh_networks (
    id                UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    name              TEXT        NOT NULL,
    description       TEXT        NOT NULL DEFAULT '',
    subnet            TEXT        NOT NULL,
    owner_id          UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    invite_code       TEXT        NOT NULL UNIQUE,
    invite_expires_at TIMESTAMPTZ,
    max_members       INTEGER     NOT NULL DEFAULT 10,
    member_count      INTEGER     NOT NULL DEFAULT 0,
    is_active         BOOLEAN     NOT NULL DEFAULT TRUE,
    is_session        BOOLEAN     NOT NULL DEFAULT FALSE,
    is_public         BOOLEAN     NOT NULL DEFAULT FALSE,
    country_code      TEXT        NOT NULL DEFAULT '',
    public_ip         TEXT        NOT NULL DEFAULT '',
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_mesh_networks_owner ON mesh_networks (owner_id);
CREATE INDEX IF NOT EXISTS idx_mesh_networks_invite ON mesh_networks (invite_code);
CREATE INDEX IF NOT EXISTS idx_mesh_networks_session ON mesh_networks (is_session) WHERE is_session = TRUE;
CREATE INDEX IF NOT EXISTS idx_mesh_networks_public ON mesh_networks (is_public) WHERE is_public = TRUE;
CREATE INDEX IF NOT EXISTS idx_mesh_networks_admin_state_created
    ON mesh_networks (is_active, created_at DESC, id DESC) WHERE is_session = TRUE;
CREATE INDEX IF NOT EXISTS idx_mesh_networks_admin_name
    ON mesh_networks (lower(name) text_pattern_ops, id) WHERE is_session = TRUE;
CREATE INDEX IF NOT EXISTS idx_mesh_networks_admin_country
    ON mesh_networks (lower(country_code) text_pattern_ops, id) WHERE is_session = TRUE;

-- ============================================================
-- Table: mesh_members
-- ============================================================
CREATE TABLE IF NOT EXISTS mesh_members (
    id             UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    mesh_id        UUID        NOT NULL REFERENCES mesh_networks(id) ON DELETE CASCADE,
    user_id        UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    peer_id        UUID        REFERENCES peers(id) ON DELETE SET NULL,
    public_key     TEXT        NOT NULL DEFAULT '',
    preshared_key  TEXT        NOT NULL DEFAULT '',
    preshared_key_ciphertext BYTEA,
    preshared_key_version SMALLINT,
    mesh_ip        TEXT        NOT NULL,
    endpoint       TEXT        NOT NULL DEFAULT '',
    is_exit_node   BOOLEAN     NOT NULL DEFAULT FALSE,
    proxy_port     INTEGER     NOT NULL DEFAULT 0,
    joined_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    proxy_scheme   VARCHAR(20) NOT NULL DEFAULT 'socks5',
    supports_tcp   BOOLEAN     NOT NULL DEFAULT TRUE,
    supports_udp   BOOLEAN     NOT NULL DEFAULT FALSE,
    CONSTRAINT uq_mesh_members_mesh_ip UNIQUE (mesh_id, mesh_ip),
    CONSTRAINT uq_mesh_members_mesh_user UNIQUE (mesh_id, user_id),
    CONSTRAINT chk_mesh_members_proxy_scheme CHECK (proxy_scheme IN ('socks5', 'http-connect')),
    CONSTRAINT chk_mesh_members_preshared_key_encryption CHECK (
        (preshared_key_ciphertext IS NULL AND preshared_key_version IS NULL)
        OR (preshared_key_ciphertext IS NOT NULL AND preshared_key_version = 1 AND octet_length(preshared_key_ciphertext) >= 40)
    ),
    CONSTRAINT chk_mesh_members_preshared_key_single_representation CHECK (
        preshared_key = '' OR preshared_key_ciphertext IS NULL
    )
);

CREATE INDEX IF NOT EXISTS idx_mesh_members_mesh ON mesh_members (mesh_id);
CREATE INDEX IF NOT EXISTS idx_mesh_members_user ON mesh_members (user_id);
CREATE INDEX IF NOT EXISTS idx_mesh_members_exit_node
    ON mesh_members (mesh_id, is_exit_node) WHERE is_exit_node = TRUE;

-- ============================================================
-- Table: user_exit_node
-- ============================================================
CREATE TABLE IF NOT EXISTS user_exit_node (
    user_id        UUID        PRIMARY KEY,
    mesh_ip        TEXT        NOT NULL,
    proxy_port     INTEGER     NOT NULL,
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    proxy_scheme   VARCHAR(20) NOT NULL DEFAULT 'socks5',
    supports_tcp   BOOLEAN     NOT NULL DEFAULT TRUE,
    supports_udp   BOOLEAN     NOT NULL DEFAULT FALSE,
    CONSTRAINT chk_user_exit_node_proxy_scheme CHECK (proxy_scheme IN ('socks5', 'http-connect'))
);

-- ============================================================
-- Table: ip_country_cache
-- ============================================================
CREATE TABLE IF NOT EXISTS ip_country_cache (
    ip             TEXT        PRIMARY KEY,
    country_code   TEXT        NOT NULL,
    expires_at     TIMESTAMPTZ NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ============================================================
-- Table: trusted_extension_origins
-- ============================================================
CREATE TABLE IF NOT EXISTS trusted_extension_origins (
    id             UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    origin         TEXT        NOT NULL UNIQUE,
    revoked        BOOLEAN     NOT NULL DEFAULT FALSE,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_extension_origins_admin_state_updated
    ON trusted_extension_origins (revoked, updated_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_extension_origins_admin_origin
    ON trusted_extension_origins (lower(origin) text_pattern_ops, id);

-- ============================================================
-- Table: audit_logs
-- ============================================================
CREATE TABLE IF NOT EXISTS audit_logs (
    id             UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id        UUID        REFERENCES users(id) ON DELETE SET NULL,
    action         TEXT        NOT NULL,
    resource_type  TEXT        NOT NULL DEFAULT '',
    resource_id    TEXT        NOT NULL DEFAULT '',
    ip_address     TEXT        NOT NULL DEFAULT '',
    user_agent     TEXT        NOT NULL DEFAULT '',
    metadata       JSONB       NOT NULL DEFAULT '{}'::JSONB,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at ON audit_logs (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_admin_action_created
    ON audit_logs (action, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_admin_action_search
    ON audit_logs (lower(action) text_pattern_ops, id);

-- Complete referencing-side indexes for foreign-key maintenance, including
-- inactive and historical rows that are intentionally omitted by hot-path
-- partial indexes.
CREATE INDEX IF NOT EXISTS idx_audit_logs_user_fk
    ON audit_logs (user_id);
CREATE INDEX IF NOT EXISTS idx_desired_revisions_previous_fk
    ON desired_revisions (node_id, previous_revision);
CREATE INDEX IF NOT EXISTS idx_device_certificates_server_fk
    ON device_certificates (server_id);
CREATE INDEX IF NOT EXISTS idx_device_certificates_device_owner_fk
    ON device_certificates (device_id, user_id);
CREATE INDEX IF NOT EXISTS idx_mesh_members_peer_fk
    ON mesh_members (peer_id);
CREATE INDEX IF NOT EXISTS idx_node_enrollment_tokens_node_fk
    ON node_enrollment_tokens (node_id);
CREATE INDEX IF NOT EXISTS idx_node_observations_revision_fk
    ON node_observations (node_id, applied_revision);
CREATE INDEX IF NOT EXISTS idx_peer_operations_device_owner_fk
    ON peer_operations (device_id, user_id);
CREATE INDEX IF NOT EXISTS idx_peer_operations_previous_peer_fk
    ON peer_operations (previous_peer_id);
CREATE INDEX IF NOT EXISTS idx_peers_device_owner_fk
    ON peers (device_id, user_id);
CREATE INDEX IF NOT EXISTS idx_peers_provision_operation_fk
    ON peers (provision_operation_id);
CREATE INDEX IF NOT EXISTS idx_peers_server_fk
    ON peers (server_id);
CREATE INDEX IF NOT EXISTS idx_vpn_servers_node_fk
    ON vpn_servers (node_id);

COMMIT;
CREATE TABLE proxy_data_usage (
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    period_start DATE NOT NULL,
    used_bytes BIGINT NOT NULL CHECK (used_bytes >= 0),
    unlimited_bytes BIGINT NOT NULL DEFAULT 0 CHECK (unlimited_bytes >= 0),
    PRIMARY KEY (user_id, period_start)
);

CREATE TABLE proxy_plan_onboarding (
    user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    accepted_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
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
