#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
POSTGRES_IMAGE="${POSTGRES_IMAGE:-docker.io/library/postgres:19-alpine}"
container="midori-migration-test-${BASHPID}-${RANDOM}-${RANDOM}"

cleanup() {
  podman rm -f "${container}" >/dev/null 2>&1 || true
}
trap cleanup EXIT

podman run -d --name "${container}" \
  -e POSTGRES_USER=midori \
  -e POSTGRES_PASSWORD=migration-test-only \
  -e POSTGRES_DB=midori_vpn \
  --tmpfs /var/lib/postgresql:rw,size=512m \
  -v "${ROOT_DIR}/internal/db/migrations:/migrations:ro,Z" \
  -v "${ROOT_DIR}/internal/db/schema.sql:/schema.sql:ro,Z" \
  "${POSTGRES_IMAGE}" >/dev/null

for _ in {1..60}; do
  if podman exec "${container}" pg_isready -U midori -d midori_vpn >/dev/null 2>&1; then
    break
  fi
  sleep 1
done
podman exec "${container}" pg_isready -U midori -d midori_vpn >/dev/null

podman exec "${container}" sh -ceu '
  for file in /migrations/*.up.sql; do
    [ "$(basename "$file")" = "000012_persistent_devices.up.sql" ] && break
    psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn -f "$file" >/dev/null
  done
'

# Seed the version-11 schema so migration 12 proves its historical backfill.
podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn -c "
  INSERT INTO users (id, authentik_uid, email)
  VALUES ('10000000-0000-4000-8000-000000000001', 'migration-device-user', 'migration@test.invalid');
  INSERT INTO vpn_servers (id, name, host)
  VALUES ('20000000-0000-4000-8000-000000000001', 'Migration Server', 'migration.test.invalid');
  INSERT INTO vpn_server_transports (server_id, protocol, endpoint, port, enabled, priority)
  VALUES ('20000000-0000-4000-8000-000000000001', 'wireguard', 'migration.test.invalid', 51820, FALSE, 100);
  INSERT INTO peers (id, user_id, server_id, public_key, assigned_ip, is_active, device_name, created_at)
  VALUES
    ('30000000-0000-4000-8000-000000000001', '10000000-0000-4000-8000-000000000001', '20000000-0000-4000-8000-000000000001', 'active-key-one', '10.88.0.2/32', TRUE, 'desktop', NOW() - INTERVAL '3 hours'),
    ('30000000-0000-4000-8000-000000000002', '10000000-0000-4000-8000-000000000001', '20000000-0000-4000-8000-000000000001', 'active-key-two', '10.88.0.3/32', TRUE, 'desktop', NOW() - INTERVAL '2 hours'),
    ('30000000-0000-4000-8000-000000000003', '10000000-0000-4000-8000-000000000001', '20000000-0000-4000-8000-000000000001', 'inactive-key', '10.88.0.4/32', FALSE, 'old-desktop', NOW() - INTERVAL '1 hour');
  INSERT INTO device_certificates (
    id, user_id, server_id, device_name, serial_number, certificate_pem,
    public_key_sha256, not_before, not_after, revoked_at
  ) VALUES
    ('40000000-0000-4000-8000-000000000001', '10000000-0000-4000-8000-000000000001', '20000000-0000-4000-8000-000000000001', 'desktop', '1001', 'CERT-ONE', repeat('a', 64), NOW() - INTERVAL '1 day', NOW() + INTERVAL '1 day', NULL),
    ('40000000-0000-4000-8000-000000000002', '10000000-0000-4000-8000-000000000001', '20000000-0000-4000-8000-000000000001', 'certificate-only', '1002', 'CERT-TWO', repeat('b', 64), NOW() - INTERVAL '1 day', NOW() + INTERVAL '1 day', NULL),
    ('40000000-0000-4000-8000-000000000003', '10000000-0000-4000-8000-000000000001', '20000000-0000-4000-8000-000000000001', 'revoked-device', '1003', 'CERT-THREE', repeat('c', 64), NOW() - INTERVAL '2 days', NOW() + INTERVAL '1 day', NOW() - INTERVAL '1 day');
" >/dev/null

podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn \
  -f /migrations/000012_persistent_devices.up.sql >/dev/null
podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn \
  -f /migrations/000013_peer_operations.up.sql >/dev/null
podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn \
  -f /migrations/000014_previous_peer_operation.up.sql >/dev/null
podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn \
  -f /migrations/000015_safe_admin_operations.up.sql >/dev/null
podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn \
  -f /migrations/000016_encrypt_preshared_keys.up.sql >/dev/null
podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn \
  -f /migrations/000017_multicluster_model.up.sql >/dev/null
podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn \
  -f /migrations/000018_node_enrollment_identity.up.sql >/dev/null
podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn \
  -f /migrations/000019_dashboard_recent_sessions_index.up.sql >/dev/null
podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn \
  -f /migrations/000020_admin_list_pagination.up.sql >/dev/null
podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn \
  -f /migrations/000021_central_transport_certification.up.sql >/dev/null
podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn \
  -f /migrations/000022_foreign_key_indexes.up.sql >/dev/null
podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn \
  -f /migrations/000023_failover_contract.up.sql >/dev/null

for direction in up down up; do
  podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn \
    -f "/migrations/000024_proxy_data_plan.${direction}.sql" >/dev/null
done
for direction in up down up; do
  podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn \
    -f "/migrations/000025_proxy_data_promotions.${direction}.sql" >/dev/null
done
podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn -c "
  INSERT INTO proxy_data_usage (user_id, period_start, used_bytes)
  VALUES ('10000000-0000-4000-8000-000000000001', '2026-12-01', 42);
" >/dev/null
for direction in up down up; do
  podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn \
    -f "/migrations/000026_proxy_data_transferred.${direction}.sql" >/dev/null
done
proxy_usage="$(podman exec "${container}" psql -U midori -d midori_vpn -Atc \
  "SELECT used_bytes, unlimited_bytes FROM proxy_data_usage WHERE user_id = '10000000-0000-4000-8000-000000000001'")"
[ "${proxy_usage}" = "42|0" ] || { printf 'error: migration 26 did not preserve existing metered usage\n' >&2; exit 1; }

failover_columns="$(podman exec "${container}" psql -U midori -d midori_vpn -Atc \
  "SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = 'public' AND ((table_name = 'vpn_servers' AND column_name = 'probe_url') OR (table_name = 'peer_operations' AND column_name = 'connection_reason'))")"
[ "${failover_columns}" = "2" ] || { printf 'error: migration 23 created %s of 2 failover columns\n' "${failover_columns}" >&2; exit 1; }
historical_probe_url="$(podman exec "${container}" psql -U midori -d midori_vpn -Atc \
  "SELECT probe_url FROM vpn_servers WHERE id = '20000000-0000-4000-8000-000000000001'")"
[ -z "${historical_probe_url}" ] || { printf 'error: migration 23 made a historical server eligible without an explicit probe URL\n' >&2; exit 1; }
if podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn -c \
  "UPDATE vpn_servers SET probe_url = 'http://unsafe.test/.well-known/midorivpn/edge-health' WHERE id = '20000000-0000-4000-8000-000000000001'" >/dev/null 2>&1; then
  printf 'error: migration 23 accepted an insecure probe URL\n' >&2
  exit 1
fi

foreign_key_indexes="$(podman exec "${container}" psql -U midori -d midori_vpn -Atc \
  "SELECT COUNT(*) FROM pg_indexes WHERE schemaname = 'public' AND indexname ~ '^idx_.*_fk$'")"
[ "${foreign_key_indexes}" = "13" ] || { printf 'error: migration 22 created %s of 13 foreign-key indexes\n' "${foreign_key_indexes}" >&2; exit 1; }

multicluster_tables="$(podman exec "${container}" psql -U midori -d midori_vpn -Atc \
  "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = 'public' AND table_name IN ('clusters','core_nodes','node_enrollment_tokens','desired_revisions','node_observations')")"
[ "${multicluster_tables}" = "5" ] || { printf 'error: migration 17 created %s of 5 multicluster tables\n' "${multicluster_tables}" >&2; exit 1; }
server_node_columns="$(podman exec "${container}" psql -U midori -d midori_vpn -Atc \
  "SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'vpn_servers' AND column_name IN ('node_id','legacy_node_unbound')")"
[ "${server_node_columns}" = "2" ] || { printf 'error: migration 17 created %s of 2 server-node columns\n' "${server_node_columns}" >&2; exit 1; }
legacy_server_rows="$(podman exec "${container}" psql -U midori -d midori_vpn -Atc \
  "SELECT COUNT(*) FROM vpn_servers WHERE node_id IS NULL AND legacy_node_unbound = TRUE")"
[ "${legacy_server_rows}" = "1" ] || { printf 'error: migration 17 did not explicitly mark the historical server\n' >&2; exit 1; }
placement_function="$(podman exec "${container}" psql -U midori -d midori_vpn -Atc \
  "SELECT to_regprocedure('vpn_server_placement_eligible(uuid,text,interval,boolean)') IS NOT NULL")"
[ "${placement_function}" = "t" ] || { printf 'error: migration 17 did not create the placement gate\n' >&2; exit 1; }
node_identity_columns="$(podman exec "${container}" psql -U midori -d midori_vpn -Atc \
  "SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'core_nodes' AND column_name IN ('identity_public_key','enrolled_at')")"
[ "${node_identity_columns}" = "2" ] || { printf 'error: migration 18 created %s of 2 node identity columns\n' "${node_identity_columns}" >&2; exit 1; }
node_identity_index="$(podman exec "${container}" psql -U midori -d midori_vpn -Atc \
  "SELECT to_regclass('public.uq_core_nodes_identity_public_key') IS NOT NULL")"
[ "${node_identity_index}" = "t" ] || { printf 'error: migration 18 did not create the unique node identity index\n' >&2; exit 1; }
dashboard_sessions_index="$(podman exec "${container}" psql -U midori -d midori_vpn -Atc \
  "SELECT to_regclass('public.idx_peers_user_created') IS NOT NULL")"
[ "${dashboard_sessions_index}" = "t" ] || { printf 'error: migration 19 did not create the dashboard recent-sessions index\n' >&2; exit 1; }
admin_list_indexes="$(podman exec "${container}" psql -U midori -d midori_vpn -Atc \
  "SELECT COUNT(*) FROM pg_indexes WHERE schemaname = 'public' AND indexname ~ '^(idx_users_admin_|idx_vpn_servers_admin_|idx_peers_admin_|idx_mesh_networks_admin_|idx_extension_origins_admin_|idx_audit_logs_admin_)'")"
[ "${admin_list_indexes}" = "21" ] || { printf 'error: migration 20 created %s of 21 administrative list indexes\n' "${admin_list_indexes}" >&2; exit 1; }
placement_authority="$(podman exec "${container}" psql -U midori -d midori_vpn -Atc \
  "SELECT position('transport.metadata' in definition) > 0 AND position('observation.transport_states' in definition) = 0 FROM (SELECT pg_get_functiondef('vpn_server_placement_eligible(uuid,text,interval,boolean)'::regprocedure) AS definition) inspected")"
[ "${placement_authority}" = "t" ] || {
  printf 'error: migration 21 did not make central transport certification authoritative\n' >&2
  exit 1
}
podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn -c \
  "INSERT INTO clusters (id, name, region) VALUES ('80000000-0000-4000-8000-000000000019', 'DNS label guard', 'test')" >/dev/null
if podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn -c \
  "INSERT INTO core_nodes (cluster_id, name, management_host) VALUES ('80000000-0000-4000-8000-000000000019', 'invalid-', 'invalid.test')" >/dev/null 2>&1; then
  printf 'error: migration 18 accepted a node name with a trailing hyphen\n' >&2
  exit 1
fi
podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn -c \
  "DELETE FROM clusters WHERE id = '80000000-0000-4000-8000-000000000019'" >/dev/null

encrypted_psk_columns="$(podman exec "${container}" psql -U midori -d midori_vpn -Atc \
  "SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = 'public' AND table_name IN ('peers','peer_operations','mesh_members') AND column_name IN ('preshared_key_ciphertext','preshared_key_version')")"
[ "${encrypted_psk_columns}" = "6" ] || { printf 'error: migration 16 created %s of 6 encrypted PSK columns\n' "${encrypted_psk_columns}" >&2; exit 1; }
if podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn -c \
  "UPDATE peers SET preshared_key = 'legacy', preshared_key_ciphertext = decode(repeat('ab', 40), 'hex'), preshared_key_version = 1 WHERE id = '30000000-0000-4000-8000-000000000001'" >/dev/null 2>&1; then
  printf 'error: migration 16 allowed simultaneous plaintext and ciphertext\n' >&2
  exit 1
fi

draining_column="$(podman exec "${container}" psql -U midori -d midori_vpn -Atc \
  "SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'vpn_servers' AND column_name = 'draining_at'")"
[ "${draining_column}" = "1" ] || { printf 'error: migration 15 did not add draining_at\n' >&2; exit 1; }
admin_indexes="$(podman exec "${container}" psql -U midori -d midori_vpn -Atc \
  "SELECT COUNT(*) FROM pg_indexes WHERE schemaname = 'public' AND indexname IN ('idx_peers_user_active','idx_peers_server_active','idx_peer_operations_user_live','idx_peer_operations_previous_peer_live')")"
[ "${admin_indexes}" = "4" ] || { printf 'error: migration 15 created %s of 4 administrative indexes\n' "${admin_indexes}" >&2; exit 1; }

remaining="$(podman exec "${container}" psql -U midori -d midori_vpn -Atc \
  "SELECT count(*) FROM information_schema.columns WHERE table_name = 'vpn_servers' AND column_name IN ('proxy_port','proxy_scheme','wss_tunnel_enabled','wss_host','wss_port')")"
[ "${remaining}" = "0" ] || { printf 'error: migration 9 left %s retired columns\n' "${remaining}" >&2; exit 1; }

certificate_table="$(podman exec "${container}" psql -U midori -d midori_vpn -Atc \
  "SELECT to_regclass('public.device_certificates') IS NOT NULL")"
[ "${certificate_table}" = "t" ] || { printf 'error: migration 10 did not create device_certificates\n' >&2; exit 1; }

mesh_capabilities="$(podman exec "${container}" psql -U midori -d midori_vpn -Atc \
  "SELECT count(*) FROM information_schema.columns WHERE table_schema = 'public' AND ((table_name = 'mesh_members' AND column_name IN ('proxy_scheme','supports_tcp','supports_udp')) OR (table_name = 'user_exit_node' AND column_name IN ('proxy_scheme','supports_tcp','supports_udp')))")"
[ "${mesh_capabilities}" = "6" ] || { printf 'error: migration 11 created %s of 6 exit-node capability columns\n' "${mesh_capabilities}" >&2; exit 1; }

device_table="$(podman exec "${container}" psql -U midori -d midori_vpn -Atc \
  "SELECT to_regclass('public.devices') IS NOT NULL")"
[ "${device_table}" = "t" ] || { printf 'error: migration 12 did not create devices\n' >&2; exit 1; }

legacy_devices="$(podman exec "${container}" psql -U midori -d midori_vpn -Atc \
  "SELECT COUNT(*) FROM devices WHERE user_id = '10000000-0000-4000-8000-000000000001' AND client_instance_id IS NULL AND device_type = 'manual'")"
[ "${legacy_devices}" = "4" ] || { printf 'error: migration 12 created %s legacy devices, expected 4\n' "${legacy_devices}" >&2; exit 1; }

active_peer_devices="$(podman exec "${container}" psql -U midori -d midori_vpn -Atc \
  "SELECT COUNT(DISTINCT device_id) FROM peers WHERE is_active = TRUE AND device_id IS NOT NULL")"
[ "${active_peer_devices}" = "2" ] || { printf 'error: active peers mapped to %s distinct devices, expected 2\n' "${active_peer_devices}" >&2; exit 1; }

inactive_peer_devices="$(podman exec "${container}" psql -U midori -d midori_vpn -Atc \
  "SELECT COUNT(*) FROM peers WHERE is_active = FALSE AND device_id IS NOT NULL")"
[ "${inactive_peer_devices}" = "0" ] || { printf 'error: inactive peers unexpectedly created visible devices\n' >&2; exit 1; }

certificate_devices="$(podman exec "${container}" psql -U midori -d midori_vpn -Atc \
  "SELECT COUNT(*) FILTER (WHERE revoked_at IS NULL AND device_id IS NOT NULL) || ':' || COUNT(*) FILTER (WHERE revoked_at IS NOT NULL AND device_id IS NULL) FROM device_certificates")"
[ "${certificate_devices}" = "2:1" ] || { printf 'error: certificate backfill mismatch: %s\n' "${certificate_devices}" >&2; exit 1; }

if podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn -c \
  "UPDATE peers SET device_id = NULL WHERE id = '30000000-0000-4000-8000-000000000001'" >/dev/null 2>&1; then
  printf 'error: migration 12 allowed an active peer without device_id\n' >&2
  exit 1
fi

operation_table="$(podman exec "${container}" psql -U midori -d midori_vpn -Atc \
  "SELECT to_regclass('public.peer_operations') IS NOT NULL")"
[ "${operation_table}" = "t" ] || { printf 'error: migration 13 did not create peer_operations\n' >&2; exit 1; }

# Live operations are exclusive by device and key and block deletion of every
# parent required to reconcile them.
podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn -c "
  INSERT INTO users (id, authentik_uid, email)
  VALUES ('10000000-0000-4000-8000-000000000013', 'operation-user', 'operation@test.invalid');
  INSERT INTO vpn_servers (id, name, host)
  VALUES ('20000000-0000-4000-8000-000000000013', 'Operation Server', 'operation.test.invalid');
  INSERT INTO vpn_server_transports (server_id, protocol, endpoint, port, enabled, priority)
  VALUES ('20000000-0000-4000-8000-000000000013', 'wireguard', 'operation.test.invalid', 51820, FALSE, 100);
  INSERT INTO devices (id, user_id, client_instance_id, reported_name, device_type)
  VALUES ('50000000-0000-4000-8000-000000000013', '10000000-0000-4000-8000-000000000013',
          '60000000-0000-4000-8000-000000000013', 'operation-host', 'desktop');
  INSERT INTO peer_operations (
    id, action, state, user_id, device_id, server_id, public_key,
    capacity_reserved, attempts
  ) VALUES (
    '70000000-0000-4000-8000-000000000013', 'connect', 'pending',
    '10000000-0000-4000-8000-000000000013', '50000000-0000-4000-8000-000000000013',
    '20000000-0000-4000-8000-000000000013', repeat('A', 43) || '=', TRUE, 1
  );
" >/dev/null
operation_reason="$(podman exec "${container}" psql -U midori -d midori_vpn -Atc \
  "SELECT connection_reason FROM peer_operations WHERE id = '70000000-0000-4000-8000-000000000013'")"
[ "${operation_reason}" = "user" ] || { printf 'error: migration 23 did not default historical connection reason\n' >&2; exit 1; }
if podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn -c \
  "UPDATE peer_operations SET connection_reason = 'retry' WHERE id = '70000000-0000-4000-8000-000000000013'" >/dev/null 2>&1; then
  printf 'error: migration 23 accepted an invalid connection reason\n' >&2
  exit 1
fi
for parent_delete in \
  "DELETE FROM users WHERE id = '10000000-0000-4000-8000-000000000013'" \
  "DELETE FROM devices WHERE id = '50000000-0000-4000-8000-000000000013'" \
  "DELETE FROM vpn_servers WHERE id = '20000000-0000-4000-8000-000000000013'"; do
  if podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn -c "${parent_delete}" >/dev/null 2>&1; then
    printf 'error: migration 13 allowed parent deletion with a live operation\n' >&2
    exit 1
  fi
done
if podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn -c "
  INSERT INTO peer_operations (
    id, action, state, user_id, device_id, server_id, public_key
  ) VALUES (
    '70000000-0000-4000-8000-000000000014', 'connect', 'pending',
    '10000000-0000-4000-8000-000000000013', '50000000-0000-4000-8000-000000000013',
    '20000000-0000-4000-8000-000000000013', repeat('B', 43) || '='
  )" >/dev/null 2>&1; then
  printf 'error: migration 13 allowed concurrent live operations for one device\n' >&2
  exit 1
fi
podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn -c "
  UPDATE peer_operations
  SET state = 'failed', capacity_reserved = FALSE, last_error = 'test terminal state'
  WHERE id = '70000000-0000-4000-8000-000000000013';
  DELETE FROM users WHERE id = '10000000-0000-4000-8000-000000000013';
" >/dev/null

# Secondary adapter references are intentionally non-unique.
podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn -c \
  "UPDATE devices SET adapter_reference = 'net-v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' WHERE id IN (SELECT id FROM devices ORDER BY id LIMIT 2)" >/dev/null

# A registered installation ID is unique only within one user.
podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn -c \
  "INSERT INTO devices (user_id, client_instance_id, reported_name, device_type) VALUES ('10000000-0000-4000-8000-000000000001', '50000000-0000-4000-8000-000000000001', 'registered-one', 'desktop')" >/dev/null
if podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn -c \
  "INSERT INTO devices (user_id, client_instance_id, reported_name, device_type) VALUES ('10000000-0000-4000-8000-000000000001', '50000000-0000-4000-8000-000000000001', 'registered-two', 'desktop')" >/dev/null 2>&1; then
  printf 'error: migration 12 allowed a duplicate client_instance_id for one user\n' >&2
  exit 1
fi

if podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn -c \
  "UPDATE device_certificates SET device_id = NULL WHERE id = '40000000-0000-4000-8000-000000000001'" >/dev/null 2>&1; then
  printf 'error: migration 12 allowed an unrevoked certificate without device_id\n' >&2
  exit 1
fi

# Composite ownership prevents cross-user device references while deferred
# checks still allow deleting a user and all of its related rows atomically.
podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn -c "
  INSERT INTO users (id, authentik_uid, email)
  VALUES ('10000000-0000-4000-8000-000000000002', 'cascade-device-user', 'cascade@test.invalid');
" >/dev/null
if podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn -c \
  "INSERT INTO peers (user_id, server_id, public_key, assigned_ip, is_active, device_name, device_id) VALUES ('10000000-0000-4000-8000-000000000002', '20000000-0000-4000-8000-000000000001', 'wrong-owner-key', '10.88.0.20/32', FALSE, 'wrong-owner', (SELECT id FROM devices WHERE user_id = '10000000-0000-4000-8000-000000000001' LIMIT 1))" >/dev/null 2>&1; then
  printf 'error: migration 12 allowed a cross-user device reference\n' >&2
  exit 1
fi
podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn -c "
  INSERT INTO devices (id, user_id, client_instance_id, reported_name, device_type)
  VALUES ('50000000-0000-4000-8000-000000000002', '10000000-0000-4000-8000-000000000002', '60000000-0000-4000-8000-000000000002', 'cascade-host', 'desktop');
  INSERT INTO peers (user_id, server_id, public_key, assigned_ip, is_active, device_name, device_id)
  VALUES ('10000000-0000-4000-8000-000000000002', '20000000-0000-4000-8000-000000000001', 'cascade-key', '10.88.0.21/32', TRUE, 'cascade-host', '50000000-0000-4000-8000-000000000002');
  INSERT INTO device_certificates (
    id, user_id, server_id, device_name, device_id, serial_number,
    certificate_pem, public_key_sha256, not_before, not_after
  ) VALUES (
    '40000000-0000-4000-8000-000000000020', '10000000-0000-4000-8000-000000000002',
    '20000000-0000-4000-8000-000000000001', 'cascade-host', '50000000-0000-4000-8000-000000000002',
    '1020', 'CERT-CASCADE', repeat('f', 64), NOW() - INTERVAL '1 day', NOW() + INTERVAL '1 day'
  );
  DELETE FROM users WHERE id = '10000000-0000-4000-8000-000000000002';
" >/dev/null
cascade_rows="$(podman exec "${container}" psql -U midori -d midori_vpn -Atc \
  "SELECT (SELECT COUNT(*) FROM devices WHERE user_id = '10000000-0000-4000-8000-000000000002') + (SELECT COUNT(*) FROM peers WHERE user_id = '10000000-0000-4000-8000-000000000002') + (SELECT COUNT(*) FROM device_certificates WHERE user_id = '10000000-0000-4000-8000-000000000002')")"
[ "${cascade_rows}" = "0" ] || { printf 'error: user cascade left %s device-related rows\n' "${cascade_rows}" >&2; exit 1; }

podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn \
  -f /migrations/000023_failover_contract.down.sql >/dev/null
failover_columns="$(podman exec "${container}" psql -U midori -d midori_vpn -Atc \
  "SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = 'public' AND column_name IN ('probe_url','connection_reason')")"
[ "${failover_columns}" = "0" ] || { printf 'error: migration 23 rollback left %s failover columns\n' "${failover_columns}" >&2; exit 1; }

podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn \
  -f /migrations/000022_foreign_key_indexes.down.sql >/dev/null
foreign_key_indexes="$(podman exec "${container}" psql -U midori -d midori_vpn -Atc \
  "SELECT COUNT(*) FROM pg_indexes WHERE schemaname = 'public' AND indexname ~ '^idx_.*_fk$'")"
[ "${foreign_key_indexes}" = "0" ] || { printf 'error: migration 22 rollback left %s foreign-key indexes\n' "${foreign_key_indexes}" >&2; exit 1; }

podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn \
  -f /migrations/000021_central_transport_certification.down.sql >/dev/null
placement_authority="$(podman exec "${container}" psql -U midori -d midori_vpn -Atc \
  "SELECT position('observation.transport_states' in pg_get_functiondef('vpn_server_placement_eligible(uuid,text,interval,boolean)'::regprocedure)) > 0")"
[ "${placement_authority}" = "t" ] || {
  printf 'error: migration 21 rollback did not restore the migration-17 placement definition\n' >&2
  exit 1
}

podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn \
  -f /migrations/000020_admin_list_pagination.down.sql >/dev/null
admin_list_indexes="$(podman exec "${container}" psql -U midori -d midori_vpn -Atc \
  "SELECT COUNT(*) FROM pg_indexes WHERE schemaname = 'public' AND indexname ~ '^(idx_users_admin_|idx_vpn_servers_admin_|idx_peers_admin_|idx_mesh_networks_admin_|idx_extension_origins_admin_|idx_audit_logs_admin_)'")"
[ "${admin_list_indexes}" = "0" ] || { printf 'error: migration 20 rollback left %s administrative list indexes\n' "${admin_list_indexes}" >&2; exit 1; }

podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn \
  -f /migrations/000019_dashboard_recent_sessions_index.down.sql >/dev/null
dashboard_sessions_index="$(podman exec "${container}" psql -U midori -d midori_vpn -Atc \
  "SELECT to_regclass('public.idx_peers_user_created') IS NOT NULL")"
[ "${dashboard_sessions_index}" = "f" ] || { printf 'error: migration 19 rollback left the dashboard recent-sessions index\n' >&2; exit 1; }

# Enrollment identity rollback must refuse to discard durable identity state.
podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn -c "
  INSERT INTO clusters (id, name, region)
  VALUES ('80000000-0000-4000-8000-000000000018', 'Identity rollback guard', 'test');
  INSERT INTO core_nodes (
    id, cluster_id, name, management_host, state, identity_public_key, enrolled_at
  ) VALUES (
    '81000000-0000-4000-8000-000000000018',
    '80000000-0000-4000-8000-000000000018',
    'identity-rollback-guard',
    'identity-rollback.test.invalid',
    'inactive',
    decode(repeat('ab', 32), 'hex'),
    NOW()
  );
" >/dev/null
if podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn \
  -f /migrations/000018_node_enrollment_identity.down.sql >/dev/null 2>&1; then
  printf 'error: migration 18 rollback discarded an enrolled identity\n' >&2
  exit 1
fi
podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn -c \
  "DELETE FROM core_nodes WHERE id = '81000000-0000-4000-8000-000000000018'; DELETE FROM clusters WHERE id = '80000000-0000-4000-8000-000000000018'" >/dev/null
podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn \
  -f /migrations/000018_node_enrollment_identity.down.sql >/dev/null
node_identity_columns="$(podman exec "${container}" psql -U midori -d midori_vpn -Atc \
  "SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'core_nodes' AND column_name IN ('identity_public_key','enrolled_at')")"
[ "${node_identity_columns}" = "0" ] || { printf 'error: migration 18 rollback left %s identity columns\n' "${node_identity_columns}" >&2; exit 1; }

# A rollback must refuse to discard multicluster state. Clearing the synthetic
# value then proves that a safe rollback remains available.
podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn -c \
  "INSERT INTO clusters (id, name, region) VALUES ('80000000-0000-4000-8000-000000000017', 'Rollback guard', 'test')" >/dev/null
if podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn \
  -f /migrations/000017_multicluster_model.down.sql >/dev/null 2>&1; then
  printf 'error: migration 17 rollback discarded durable multicluster state\n' >&2
  exit 1
fi
podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn -c \
  "DELETE FROM clusters WHERE id = '80000000-0000-4000-8000-000000000017'" >/dev/null
podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn \
  -f /migrations/000017_multicluster_model.down.sql >/dev/null
multicluster_tables="$(podman exec "${container}" psql -U midori -d midori_vpn -Atc \
  "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = 'public' AND table_name IN ('clusters','core_nodes','node_enrollment_tokens','desired_revisions','node_observations')")"
[ "${multicluster_tables}" = "0" ] || { printf 'error: migration 17 rollback left %s multicluster tables\n' "${multicluster_tables}" >&2; exit 1; }

podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn -c \
  "UPDATE peers SET preshared_key_ciphertext = decode(repeat('ab', 40), 'hex'), preshared_key_version = 1 WHERE id = '30000000-0000-4000-8000-000000000001'" >/dev/null
if podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn \
  -f /migrations/000016_encrypt_preshared_keys.down.sql >/dev/null 2>&1; then
  printf 'error: migration 16 rollback discarded encrypted PSK material\n' >&2
  exit 1
fi
podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn -c \
  "UPDATE peers SET preshared_key_ciphertext = NULL, preshared_key_version = NULL WHERE id = '30000000-0000-4000-8000-000000000001'" >/dev/null
podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn \
  -f /migrations/000016_encrypt_preshared_keys.down.sql >/dev/null
encrypted_psk_columns="$(podman exec "${container}" psql -U midori -d midori_vpn -Atc \
  "SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = 'public' AND table_name IN ('peers','peer_operations','mesh_members') AND column_name IN ('preshared_key_ciphertext','preshared_key_version')")"
[ "${encrypted_psk_columns}" = "0" ] || { printf 'error: migration 16 rollback left %s encrypted PSK columns\n' "${encrypted_psk_columns}" >&2; exit 1; }

podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn \
  -f /migrations/000015_safe_admin_operations.down.sql >/dev/null
admin_artifacts="$(podman exec "${container}" psql -U midori -d midori_vpn -Atc \
  "SELECT (SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'vpn_servers' AND column_name = 'draining_at') + (SELECT COUNT(*) FROM pg_indexes WHERE schemaname = 'public' AND indexname IN ('idx_peers_user_active','idx_peers_server_active','idx_peer_operations_user_live','idx_peer_operations_previous_peer_live'))")"
[ "${admin_artifacts}" = "0" ] || { printf 'error: migration 15 rollback left %s artifacts\n' "${admin_artifacts}" >&2; exit 1; }

podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn \
  -f /migrations/000014_previous_peer_operation.down.sql >/dev/null
previous_operation_column="$(podman exec "${container}" psql -U midori -d midori_vpn -Atc \
  "SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'peer_operations' AND column_name = 'previous_operation_id'")"
[ "${previous_operation_column}" = "0" ] || { printf 'error: migration 14 rollback left previous_operation_id\n' >&2; exit 1; }

podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn \
  -f /migrations/000013_peer_operations.down.sql >/dev/null
operation_artifacts="$(podman exec "${container}" psql -U midori -d midori_vpn -Atc \
  "SELECT (to_regclass('public.peer_operations') IS NOT NULL)::int + COUNT(*) FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'peers' AND column_name = 'provision_operation_id'")"
[ "${operation_artifacts}" = "0" ] || { printf 'error: migration 13 rollback left %s operation artifacts\n' "${operation_artifacts}" >&2; exit 1; }

podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn \
  -f /migrations/000012_persistent_devices.down.sql >/dev/null
device_columns="$(podman exec "${container}" psql -U midori -d midori_vpn -Atc \
  "SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = 'public' AND ((table_name = 'peers' AND column_name = 'device_id') OR (table_name = 'device_certificates' AND column_name = 'device_id'))")"
[ "${device_columns}" = "0" ] || { printf 'error: migration 12 rollback left %s device_id columns\n' "${device_columns}" >&2; exit 1; }
device_table="$(podman exec "${container}" psql -U midori -d midori_vpn -Atc \
  "SELECT to_regclass('public.devices') IS NOT NULL")"
[ "${device_table}" = "f" ] || { printf 'error: migration 12 rollback left devices\n' >&2; exit 1; }

podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn \
  -f /migrations/000011_mesh_exit_node_capabilities.down.sql >/dev/null
mesh_capabilities="$(podman exec "${container}" psql -U midori -d midori_vpn -Atc \
  "SELECT count(*) FROM information_schema.columns WHERE table_schema = 'public' AND ((table_name = 'mesh_members' AND column_name IN ('proxy_scheme','supports_tcp','supports_udp')) OR (table_name = 'user_exit_node' AND column_name IN ('proxy_scheme','supports_tcp','supports_udp')))")"
[ "${mesh_capabilities}" = "0" ] || { printf 'error: migration 11 rollback left %s exit-node capability columns\n' "${mesh_capabilities}" >&2; exit 1; }
podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn \
  -f /migrations/000011_mesh_exit_node_capabilities.up.sql >/dev/null

podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn \
  -f /migrations/000010_device_certificates.down.sql >/dev/null
certificate_table="$(podman exec "${container}" psql -U midori -d midori_vpn -Atc \
  "SELECT to_regclass('public.device_certificates') IS NOT NULL")"
[ "${certificate_table}" = "f" ] || { printf 'error: migration 10 rollback left device_certificates\n' >&2; exit 1; }
podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn \
  -f /migrations/000010_device_certificates.up.sql >/dev/null

podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn \
  -f /migrations/000009_remove_legacy_transport_columns.down.sql >/dev/null
restored="$(podman exec "${container}" psql -U midori -d midori_vpn -Atc \
  "SELECT count(*) FROM information_schema.columns WHERE table_name = 'vpn_servers' AND column_name IN ('proxy_port','proxy_scheme','wss_tunnel_enabled','wss_host','wss_port')")"
[ "${restored}" = "5" ] || { printf 'error: migration 9 rollback restored %s of 5 columns\n' "${restored}" >&2; exit 1; }

podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn \
  -f /migrations/000009_remove_legacy_transport_columns.up.sql >/dev/null

podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn \
  -f /migrations/000012_persistent_devices.up.sql >/dev/null
podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn \
  -f /migrations/000013_peer_operations.up.sql >/dev/null
podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn \
  -f /migrations/000014_previous_peer_operation.up.sql >/dev/null
podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn \
  -f /migrations/000015_safe_admin_operations.up.sql >/dev/null
podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn \
  -f /migrations/000016_encrypt_preshared_keys.up.sql >/dev/null
podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn \
  -f /migrations/000017_multicluster_model.up.sql >/dev/null
podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn \
  -f /migrations/000018_node_enrollment_identity.up.sql >/dev/null
podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn \
  -f /migrations/000019_dashboard_recent_sessions_index.up.sql >/dev/null
podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn \
  -f /migrations/000020_admin_list_pagination.up.sql >/dev/null
podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn \
  -f /migrations/000021_central_transport_certification.up.sql >/dev/null
podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn \
  -f /migrations/000022_foreign_key_indexes.up.sql >/dev/null
podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn \
  -f /migrations/000023_failover_contract.up.sql >/dev/null

# The device-based certificate key permits equal hostnames on distinct
# registered installations without merging either device.
podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_vpn -c "
  INSERT INTO devices (id, user_id, client_instance_id, reported_name, device_type)
  VALUES
    ('50000000-0000-4000-8000-000000000011', '10000000-0000-4000-8000-000000000001', '60000000-0000-4000-8000-000000000011', 'same-host', 'desktop'),
    ('50000000-0000-4000-8000-000000000012', '10000000-0000-4000-8000-000000000001', '60000000-0000-4000-8000-000000000012', 'same-host', 'desktop');
  INSERT INTO device_certificates (
    id, user_id, server_id, device_id, device_name, serial_number,
    certificate_pem, public_key_sha256, not_before, not_after
  ) VALUES
    ('40000000-0000-4000-8000-000000000011', '10000000-0000-4000-8000-000000000001', '20000000-0000-4000-8000-000000000001', '50000000-0000-4000-8000-000000000011', 'same-host', '1011', 'CERT-ELEVEN', repeat('d', 64), NOW() - INTERVAL '1 day', NOW() + INTERVAL '1 day'),
    ('40000000-0000-4000-8000-000000000012', '10000000-0000-4000-8000-000000000001', '20000000-0000-4000-8000-000000000001', '50000000-0000-4000-8000-000000000012', 'same-host', '1012', 'CERT-TWELVE', repeat('e', 64), NOW() - INTERVAL '1 day', NOW() + INTERVAL '1 day');
" >/dev/null

# The consolidated schema must independently create a current database.
podman exec "${container}" createdb -U midori midori_schema_test
podman exec "${container}" psql -v ON_ERROR_STOP=1 -U midori -d midori_schema_test \
  -f /schema.sql >/dev/null
schema_devices="$(podman exec "${container}" psql -U midori -d midori_schema_test -Atc \
  "SELECT to_regclass('public.devices') IS NOT NULL")"
[ "${schema_devices}" = "t" ] || { printf 'error: consolidated schema did not create devices\n' >&2; exit 1; }
schema_operations="$(podman exec "${container}" psql -U midori -d midori_schema_test -Atc \
  "SELECT to_regclass('public.peer_operations') IS NOT NULL")"
[ "${schema_operations}" = "t" ] || { printf 'error: consolidated schema did not create peer_operations\n' >&2; exit 1; }
schema_failover_columns="$(podman exec "${container}" psql -U midori -d midori_schema_test -Atc \
  "SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = 'public' AND ((table_name = 'vpn_servers' AND column_name = 'probe_url') OR (table_name = 'peer_operations' AND column_name = 'connection_reason'))")"
[ "${schema_failover_columns}" = "2" ] || { printf 'error: consolidated schema created %s of 2 failover columns\n' "${schema_failover_columns}" >&2; exit 1; }
schema_draining="$(podman exec "${container}" psql -U midori -d midori_schema_test -Atc \
  "SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'vpn_servers' AND column_name = 'draining_at'")"
[ "${schema_draining}" = "1" ] || { printf 'error: consolidated schema did not create draining_at\n' >&2; exit 1; }
schema_encrypted_psk_columns="$(podman exec "${container}" psql -U midori -d midori_schema_test -Atc \
  "SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = 'public' AND table_name IN ('peers','peer_operations','mesh_members') AND column_name IN ('preshared_key_ciphertext','preshared_key_version')")"
[ "${schema_encrypted_psk_columns}" = "6" ] || { printf 'error: consolidated schema created %s of 6 encrypted PSK columns\n' "${schema_encrypted_psk_columns}" >&2; exit 1; }
schema_multicluster_tables="$(podman exec "${container}" psql -U midori -d midori_schema_test -Atc \
  "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = 'public' AND table_name IN ('clusters','core_nodes','node_enrollment_tokens','desired_revisions','node_observations')")"
[ "${schema_multicluster_tables}" = "5" ] || { printf 'error: consolidated schema created %s of 5 multicluster tables\n' "${schema_multicluster_tables}" >&2; exit 1; }
schema_server_node_columns="$(podman exec "${container}" psql -U midori -d midori_schema_test -Atc \
  "SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'vpn_servers' AND column_name IN ('node_id','legacy_node_unbound')")"
[ "${schema_server_node_columns}" = "2" ] || { printf 'error: consolidated schema created %s of 2 server-node columns\n' "${schema_server_node_columns}" >&2; exit 1; }
schema_node_identity_columns="$(podman exec "${container}" psql -U midori -d midori_schema_test -Atc \
  "SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'core_nodes' AND column_name IN ('identity_public_key','enrolled_at')")"
[ "${schema_node_identity_columns}" = "2" ] || { printf 'error: consolidated schema created %s of 2 node identity columns\n' "${schema_node_identity_columns}" >&2; exit 1; }
schema_node_identity_index="$(podman exec "${container}" psql -U midori -d midori_schema_test -Atc \
  "SELECT to_regclass('public.uq_core_nodes_identity_public_key') IS NOT NULL")"
[ "${schema_node_identity_index}" = "t" ] || { printf 'error: consolidated schema did not create the unique node identity index\n' >&2; exit 1; }
schema_dashboard_sessions_index="$(podman exec "${container}" psql -U midori -d midori_schema_test -Atc \
  "SELECT to_regclass('public.idx_peers_user_created') IS NOT NULL")"
[ "${schema_dashboard_sessions_index}" = "t" ] || { printf 'error: consolidated schema did not create the dashboard recent-sessions index\n' >&2; exit 1; }
schema_admin_list_indexes="$(podman exec "${container}" psql -U midori -d midori_schema_test -Atc \
  "SELECT COUNT(*) FROM pg_indexes WHERE schemaname = 'public' AND indexname ~ '^(idx_users_admin_|idx_vpn_servers_admin_|idx_peers_admin_|idx_mesh_networks_admin_|idx_extension_origins_admin_|idx_audit_logs_admin_)'")"
[ "${schema_admin_list_indexes}" = "21" ] || { printf 'error: consolidated schema created %s of 21 administrative list indexes\n' "${schema_admin_list_indexes}" >&2; exit 1; }
schema_placement_authority="$(podman exec "${container}" psql -U midori -d midori_schema_test -Atc \
  "SELECT position('transport.metadata' in definition) > 0 AND position('observation.transport_states' in definition) = 0 FROM (SELECT pg_get_functiondef('vpn_server_placement_eligible(uuid,text,interval,boolean)'::regprocedure) AS definition) inspected")"
[ "${schema_placement_authority}" = "t" ] || { printf 'error: consolidated schema did not preserve central transport certification authority\n' >&2; exit 1; }
schema_foreign_key_indexes="$(podman exec "${container}" psql -U midori -d midori_schema_test -Atc \
  "SELECT COUNT(*) FROM pg_indexes WHERE schemaname = 'public' AND indexname ~ '^idx_.*_fk$'")"
[ "${schema_foreign_key_indexes}" = "13" ] || { printf 'error: consolidated schema created %s of 13 foreign-key indexes\n' "${schema_foreign_key_indexes}" >&2; exit 1; }
schema_mesh_columns="$(podman exec "${container}" psql -U midori -d midori_schema_test -Atc \
  "SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'mesh_members' AND column_name IN ('peer_id','mesh_ip','joined_at','is_exit_node','proxy_port','proxy_scheme','supports_tcp','supports_udp')")"
[ "${schema_mesh_columns}" = "8" ] || { printf 'error: consolidated schema created %s of 8 final mesh-member columns\n' "${schema_mesh_columns}" >&2; exit 1; }

printf 'Migration chain 1-26, migrations 9-26 rollback, and consolidated schema verified on PostgreSQL 19.\n'
