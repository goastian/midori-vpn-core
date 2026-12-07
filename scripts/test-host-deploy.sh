#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
HOST_DIR="${ROOT}/deploy/host"
test_root="$(mktemp -d "${TMPDIR:-/tmp}/midorivpn-host-test.XXXXXX")"
cleanup() { rm -rf -- "${test_root}"; }
trap cleanup EXIT

fail() {
  printf 'FAIL: %s\n' "$*" >&2
  exit 1
}

bash "${ROOT}/scripts/test-management-pki.sh" >/dev/null
bash "${ROOT}/scripts/test-management-nginx.sh" >/dev/null

assert_contains() {
  local file="$1" expected="$2"
  grep -Fqx -- "${expected}" "${file}" || fail "${file} does not contain ${expected}"
}

tag_a="2.0.0-rc.1"
tag_b="2.0.0-rc.2"

target_env="${test_root}/config/midorivpn.env"
values_env="${test_root}/values.env"
install -d -m 0700 "$(dirname -- "${target_env}")"
cat > "${target_env}" <<EOF
# keep this operator comment
UNMANAGED_LOCAL=value that stays
DOMAIN=old.example.test
CORE_IMAGE=registry.example.test/midori/core:${tag_a}
EOF
cat > "${values_env}" <<EOF
DOMAIN=new.example.test
CORE_IMAGE=registry.example.test/midori/core:${tag_b}
EOF
chmod 0600 "${target_env}" "${values_env}"
bash "${HOST_DIR}/patch-env.sh" --env-file "${target_env}" --values-file "${values_env}" --backup-dir "${test_root}/backups" --backup-record "${test_root}/env-backup-record" >/dev/null
assert_contains "${target_env}" '# keep this operator comment'
assert_contains "${target_env}" 'UNMANAGED_LOCAL=value that stays'
assert_contains "${target_env}" 'DOMAIN=new.example.test'
assert_contains "${target_env}" "CORE_IMAGE=registry.example.test/midori/core:${tag_b}"
[[ "$(stat -c '%a' "${target_env}")" == 600 ]] || fail "patched environment is not mode 0600"
[[ "$(find "${test_root}/backups" -type f | wc -l)" == 1 ]] || fail "patch did not create exactly one backup"
env_backup="$(find "${test_root}/backups" -type f -print -quit)"
[[ "$(<"${test_root}/env-backup-record")" == "${env_backup}" ]] || fail "patcher did not record the exact rollback file"

cat > "${test_root}/unknown.env" <<'EOF'
UNMANAGED_LOCAL=must-not-change
EOF
chmod 0600 "${test_root}/unknown.env"
if bash "${HOST_DIR}/patch-env.sh" --env-file "${target_env}" --values-file "${test_root}/unknown.env" >/dev/null 2>&1; then
  fail "patch accepted an unmanaged key"
fi
assert_contains "${target_env}" 'UNMANAGED_LOCAL=value that stays'

cat > "${test_root}/duplicate.env" <<'EOF'
DOMAIN=one.example.test
DOMAIN=two.example.test
EOF
chmod 0600 "${test_root}/duplicate.env"
if bash "${HOST_DIR}/patch-env.sh" --env-file "${target_env}" --values-file "${test_root}/duplicate.env" >/dev/null 2>&1; then
  fail "patch accepted duplicate input"
fi
bash "${HOST_DIR}/restore-env.sh" --env-file "${target_env}" --backup-file "${env_backup}" >/dev/null
assert_contains "${target_env}" 'DOMAIN=old.example.test'
assert_contains "${target_env}" 'UNMANAGED_LOCAL=value that stays'

render_env="${test_root}/render.env"
cat > "${render_env}" <<EOF
DEPLOYMENT_PROFILE=principal
CORE_NODE_NAME=main
APP_ENV=production
CORE_IMAGE=registry.example.test/midori/core:${tag_a}
CONTROL_IMAGE=registry.example.test/midori/control:${tag_a}
POD_INFRA_IMAGE=registry.example.test/base/pause:3.10.1
POSTGRES_IMAGE=registry.example.test/base/postgres:19.0.0-alpine
PGBOUNCER_IMAGE=registry.example.test/midori/pgbouncer:1.25.2
REDIS_IMAGE=registry.example.test/base/redis:8.2.1-alpine
PROMETHEUS_IMAGE=registry.example.test/base/prometheus:3.14.0
GRAFANA_IMAGE=registry.example.test/base/grafana:13.2.1
VPN_CORE_PORT=8085
VPN_CORE_HOST_PORT=8085
CONTROL_CONTAINER_PORT=80
CONTROL_HOST_PORT=5173
PROMETHEUS_HOST_PORT=9090
GRAFANA_HOST_PORT=3000
WG_PORT=51820
WG_INTERFACE=wg0
WG_SUBNET=10.88.0.0/24
WG_CONFIG_DIR=/etc/wireguard
WG_ENDPOINT=vpn.example.test
VPN_DNS=1.1.1.1
POSTGRES_ADMIN_USER=admin
POSTGRES_ADMIN_PASSWORD=admin-secret
POSTGRES_OWNER_ROLE=owner
POSTGRES_MIGRATOR_USER=migrator
POSTGRES_MIGRATOR_PASSWORD=migrator-secret
POSTGRES_RUNTIME_USER=runtime
POSTGRES_RUNTIME_PASSWORD=runtime-secret
POSTGRES_BACKUP_USER=backup
POSTGRES_BACKUP_PASSWORD=backup-secret
PGBOUNCER_ADMIN_USER=pooladmin
PGBOUNCER_ADMIN_PASSWORD=pool-secret
POSTGRES_DB=midorivpn
REDIS_PASSWORD=redis-secret
REDIS_DB=0
PGBOUNCER_MAX_CLIENT_CONN=200
PGBOUNCER_DEFAULT_POOL_SIZE=16
PGBOUNCER_MIN_POOL_SIZE=2
PGBOUNCER_RESERVE_POOL_SIZE=4
PGBOUNCER_MAX_DB_CONNECTIONS=24
OBSERVABILITY_NETWORK=midorivpn-observability
OBSERVABILITY_CONFIG_DIR=/home/midorivpn/.config/midorivpn/observability
OBSERVABILITY_CLUSTER=main
VPN_CORE_METRICS_TARGET=midorivpn-core:9443
PROMETHEUS_MTLS_CA=/etc/midorivpn/observability/ca.crt
PROMETHEUS_MTLS_CLIENT_CERT=/etc/midorivpn/observability/client.crt
PROMETHEUS_MTLS_CLIENT_KEY=/etc/midorivpn/observability/client.key
GRAFANA_ADMIN_USER=admin
GRAFANA_ADMIN_PASSWORD=grafana-secret-strong
PUBLIC_BASE_URL=https://vpn.example.test
CONTROL_NODE_ID=control-key
CONTROL_NODE_PRIVATE_KEY=control-private-secret
NODE_AUTHORIZED_KEYS=control-key=public-key
NODE_AUTH_REDIS_URL=redis://:redis-secret@127.0.0.1:6379/0
CONTROL_DATA_ENCRYPTION_KEY=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
TRANSPORT_TOKEN_ISSUER=https://vpn.example.test
TRANSPORT_TOKEN_AUTHORIZED_KEYS=control-key=public-key
ALLOW_LEGACY_HMAC_TRANSPORT_TOKENS=false
CORS_ALLOWED_ORIGINS=https://vpn.example.test
EXTENSION_CALLBACK_PATH=/extension/callback
AUTHENTIK_ISSUER=https://auth.example.test/application/o/midorivpn/
AUTHENTIK_CLIENT_ID=midorivpn
OAUTH_ALLOWED_REDIRECT_URIS=https://vpn.example.test/extension/callback
CONTROL_OAUTH_REDIRECT_URI=https://vpn.example.test/api/v1/auth/callback
CORE_TLS_SKIP_VERIFY=false
CORE_ALLOW_INSECURE_HTTP=false
RATE_LIMIT_RPS=20
RATE_LIMIT_BURST=40
CONNECT_RATE_LIMIT_RPS=2
CONNECT_RATE_LIMIT_BURST=4
MAX_DEVICES_PER_USER=5
PROXY_ENABLED=false
PROXY_PORT=8443
PROXY_MAX_CONNS_PER_USER=10
PROXY_TLS_ENABLED=false
PROXY_TLS_TERMINATED_BY_NGINX=true
WSS_TUNNEL_ENABLED=false
WSS_TUNNEL_MAX_CLIENTS=100
MASQUE_ENABLED=false
MASQUE_PORT=443
MASQUE_HOST_PORT=8443
MASQUE_MAX_CLIENTS=100
OBSERVABILITY_MTLS_PORT=9443
OBSERVABILITY_TLS_CERT=/etc/midorivpn/observability/server.crt
OBSERVABILITY_TLS_KEY=/etc/midorivpn/observability/server.key
OBSERVABILITY_CLIENT_CA=/etc/midorivpn/observability/ca.crt
OBSERVABILITY_ALLOWED_CLIENT_URI=spiffe://midorivpn/observability/prometheus
MANAGEMENT_HOST_BIND=10.254.240.1
MANAGEMENT_PEER_ADDRESS=10.254.240.2
MANAGEMENT_HTTPS_PORT=8443
MANAGEMENT_TLS_CERT=/etc/midorivpn/management/server.crt
MANAGEMENT_TLS_KEY=/etc/midorivpn/management/server.key
MANAGEMENT_TLS_CA=/etc/midorivpn/management/ca.crt
WS_MAX_GLOBAL=1000
WS_MAX_FREE=2
WS_MAX_BASIC=5
WS_MAX_MEDIUM=10
WS_MAX_PRO=20
WS_MAX_ADMIN=50
OPENVPN_ENABLED=false
IKEV2_ENABLED=false
EOF
chmod 0600 "${render_env}"
rendered="${test_root}/rendered"
runtime_dir="${test_root}/runtime/midorivpn"
grep -Ev '^(AUTHENTIK_ISSUER|AUTHENTIK_JWKS_URL)=' "${render_env}" > "${test_root}/auth-origin.env"
printf '\nAUTHENTIK_ORIGIN_IP=192.0.2.124\nAUTHENTIK_ISSUER=https://accounts.astian.org/application/o/midori-vpn/\nAUTHENTIK_JWKS_URL=https://accounts.astian.org/application/o/midori-vpn/jwks/\n' >> "${test_root}/auth-origin.env"
bash "${HOST_DIR}/render-quadlets.sh" --env-file "${test_root}/auth-origin.env" --output-dir "${test_root}/auth-origin" --runtime-dir "${runtime_dir}" >/dev/null
grep -Fxq 'PodmanArgs=--add-host=accounts.astian.org:192.0.2.124' "${test_root}/auth-origin/rootless/midorivpn.pod" || fail "confined Authentik origin route absent"
sed 's/AUTHENTIK_ORIGIN_IP=192.0.2.124/AUTHENTIK_ORIGIN_IP=127.0.0.1/' "${test_root}/auth-origin.env" > "${test_root}/bad-auth-origin.env"
if bash "${HOST_DIR}/render-quadlets.sh" --env-file "${test_root}/bad-auth-origin.env" --output-dir "${test_root}/bad-auth-origin" >/dev/null 2>&1; then
  fail "unapproved Authentik origin accepted"
fi
grep -Ev '^(PROMETHEUS_|GRAFANA_|OBSERVABILITY_(NETWORK|CONFIG_DIR|CLUSTER)=|VPN_CORE_METRICS_TARGET=)' "${render_env}" > "${test_root}/without-collectors.env"
printf '\nOBSERVABILITY_COLLECTORS_ENABLED=false\n' >> "${test_root}/without-collectors.env"
bash "${HOST_DIR}/render-quadlets.sh" --env-file "${test_root}/without-collectors.env" --output-dir "${test_root}/without-collectors" --runtime-dir "${runtime_dir}" >/dev/null
for omitted in midorivpn-prometheus.container midorivpn-grafana.container midorivpn-prometheus-data.volume midorivpn-grafana-data.volume env/grafana.env config/prometheus.yml config/grafana-datasource.yml; do
  [[ ! -e "${test_root}/without-collectors/rootless/${omitted}" ]] || fail "disabled collectors generated ${omitted}"
done
[[ -f "${test_root}/without-collectors/rootless/midorivpn-core.container" ]] || fail "collector opt-out removed Core"
[[ -f "${test_root}/without-collectors/rootless/config/configure-roles.sql" ]] || fail "collector opt-out removed DB policy"
grep -Fq 'OBSERVABILITY_ALLOWED_CLIENT_URI=' "${test_root}/without-collectors/rootless/env/core.env" || fail "Core private TLS authorization removed"
sed 's/OBSERVABILITY_COLLECTORS_ENABLED=false/OBSERVABILITY_COLLECTORS_ENABLED=invalid/' "${test_root}/without-collectors.env" > "${test_root}/invalid-collectors.env"
if bash "${HOST_DIR}/render-quadlets.sh" --env-file "${test_root}/invalid-collectors.env" --output-dir "${test_root}/invalid-collectors" > "${test_root}/invalid-collectors.log" 2>&1; then
  fail "invalid collector boolean accepted"
fi
cp "${render_env}" "${test_root}/payment-origin.env"
printf '\nASTIAN_PAYMENT_URL=https://payments.astian.org\nASTIAN_PAYMENT_ORIGIN_IP=192.0.2.124\n' >> "${test_root}/payment-origin.env"
bash "${HOST_DIR}/render-quadlets.sh" --env-file "${test_root}/payment-origin.env" --output-dir "${test_root}/payment-origin" --runtime-dir "${runtime_dir}" >/dev/null
assert_contains "${test_root}/payment-origin/rootless/midorivpn.pod" 'PodmanArgs=--add-host=payments.astian.org:192.0.2.124'
sed 's/ASTIAN_PAYMENT_ORIGIN_IP=192.0.2.124/ASTIAN_PAYMENT_ORIGIN_IP=169.254.169.254/' "${test_root}/payment-origin.env" > "${test_root}/payment-origin-invalid.env"
if bash "${HOST_DIR}/render-quadlets.sh" --env-file "${test_root}/payment-origin-invalid.env" --output-dir "${test_root}/payment-origin-invalid" > "${test_root}/payment-origin-invalid.log" 2>&1; then
  fail "unapproved Payments origin was accepted"
fi
bash "${HOST_DIR}/render-quadlets.sh" --env-file "${render_env}" --output-dir "${rendered}" --runtime-dir "${runtime_dir}" >/dev/null
[[ "$(stat -c '%a' "${rendered}")" == 700 ]] || fail "rendered directory is not private"
assert_contains "${rendered}/rootless/midorivpn.pod" 'PodmanArgs=--sysctl=net.ipv4.ip_forward=1'
diff <(sed 's/^[^ ]*  //' "${rendered}/SHA256SUMS") \
  <(sed 's/^[^ ]*  //' "${rendered}/SHA256SUMS" | LC_ALL=C sort) ||
  fail "rendered checksum manifest is not byte-ordered for systemd export"
find "${rendered}/rootless/env" -type f ! -perm 0600 -print -quit | grep -q . && fail "rendered environment is not mode 0600"
if rg -n '(^|[=/])latest($|[[:space:]])|AutoUpdate=|[.]build$' "${rendered}" >/dev/null; then
  fail "render contains mutable deployment directives"
fi
grep -Fq 'admin-secret' "${rendered}/rootless/env/db-policy.env" || fail "policy environment is incomplete"
if grep -Fq 'admin-secret' "${rendered}/rootless/env/core.env"; then
  fail "database administrator secret leaked to Core"
fi
if grep -Fq 'grafana-secret' "${rendered}/rootless/env/core.env"; then
  fail "Grafana secret leaked to Core"
fi
assert_contains "${rendered}/rootless/env/grafana.env" 'GF_SECURITY_ADMIN_USER=admin'
assert_contains "${rendered}/rootless/env/grafana.env" 'GF_SECURITY_ADMIN_PASSWORD=grafana-secret-strong'
grep -Fq "Image=registry.example.test/midori/core:${tag_a}" "${rendered}/rootless/midorivpn-core.container" || fail "Core version tag missing"
assert_contains "${rendered}/rootless/midorivpn-postgres.container" 'User=postgres'
assert_contains "${rendered}/rootless/midorivpn-postgres.container" 'Volume=midorivpn-postgres-data.volume:/var/lib/postgresql:U,Z'
assert_contains "${rendered}/rootless/midorivpn-postgres.container" 'DropCapability=all'
assert_contains "${rendered}/rootless/midorivpn-redis.container" 'User=redis'
assert_contains "${rendered}/rootless/midorivpn-redis.container" 'Volume=midorivpn-redis-data.volume:/data:U,Z'
assert_contains "${rendered}/rootless/midorivpn.pod" 'PodmanArgs=--infra-image=registry.example.test/base/pause:3.10.1 --infra-command=/pause --network-alias=midorivpn-core'
assert_contains "${rendered}/rootless/midorivpn-prometheus.container" 'User=0'
assert_contains "${rendered}/rootless/midorivpn-prometheus.container" 'Volume=midorivpn-prometheus-data.volume:/prometheus:U,Z'
assert_contains "${rendered}/rootless/midorivpn-grafana.container" 'Volume=midorivpn-grafana-data.volume:/var/lib/grafana:U,Z'
[[ "$(stat -c %a "${rendered}/rootless/config/grafana-datasource.yml")" == 644 ]] || fail "Grafana cannot read datasource provisioning"
[[ "$(stat -c %a "${rendered}/rootless/config/grafana-dashboard-provider.yml")" == 644 ]] || fail "Grafana cannot read dashboard provisioning"
[[ "$(stat -c %a "${rendered}/rootless/config/midori-vpn-dashboard.json")" == 644 ]] || fail "Grafana cannot read the provisioned dashboard"
[[ "$(stat -c %a "${rendered}/rootless/env/grafana.env")" == 600 ]] || fail "Grafana credentials are not private"
assert_contains "${rendered}/rootless/env/core.env" 'MANAGEMENT_TLS_CA=/etc/midorivpn/management/ca.crt'
assert_contains "${rendered}/rootless/env/core.env" 'PROXY_HTTP_FORWARD_ENABLED=false'
cp "${render_env}" "${test_root}/forwarding-opt-in.env"
printf '\nPROXY_HTTP_FORWARD_ENABLED=true\n' >> "${test_root}/forwarding-opt-in.env"
bash "${HOST_DIR}/render-quadlets.sh" --env-file "${test_root}/forwarding-opt-in.env" --output-dir "${test_root}/forwarding-opt-in" --runtime-dir "${runtime_dir}" >/dev/null
assert_contains "${test_root}/forwarding-opt-in/rootless/env/core.env" 'PROXY_HTTP_FORWARD_ENABLED=true'
cp "${render_env}" "${test_root}/forwarding-invalid.env"
printf '\nPROXY_HTTP_FORWARD_ENABLED=invalid\n' >> "${test_root}/forwarding-invalid.env"
if bash "${HOST_DIR}/render-quadlets.sh" --env-file "${test_root}/forwarding-invalid.env" --output-dir "${test_root}/forwarding-invalid" --runtime-dir "${runtime_dir}" > "${test_root}/forwarding-invalid.log" 2>&1; then
  fail "invalid forwarding opt-in was accepted"
fi
grep -Fq 'PROXY_HTTP_FORWARD_ENABLED must be true or false' "${test_root}/forwarding-invalid.log" || fail "forwarding rejection did not explain its boolean policy"
grep -Fq 'Volume=/etc/midorivpn/management/ca.crt:/etc/midorivpn/management/ca.crt:ro,z' "${rendered}/rootless/midorivpn-core.container" || fail "management CA is not mounted read-only"
mtls_env="${test_root}/management-mtls.env"
cp "${render_env}" "${mtls_env}"
cat >> "${mtls_env}" <<'EOF'
MANAGEMENT_TLS_CLIENT_CERT=/etc/midorivpn/management/client.crt
MANAGEMENT_TLS_CLIENT_KEY=/etc/midorivpn/management/client.key
MANAGEMENT_TLS_LOCAL_ROUTES=https://10.254.240.2:8443=127.0.0.1:24444
EOF
mtls_render="${test_root}/management-mtls-render"
bash "${HOST_DIR}/render-quadlets.sh" --env-file "${mtls_env}" --output-dir "${mtls_render}" --runtime-dir "${runtime_dir}" >/dev/null
assert_contains "${mtls_render}/rootless/env/core.env" 'MANAGEMENT_TLS_CLIENT_CERT=/etc/midorivpn/management/client.crt'
assert_contains "${mtls_render}/rootless/env/core.env" 'MANAGEMENT_TLS_CLIENT_KEY=/etc/midorivpn/management/client.key'
assert_contains "${mtls_render}/rootless/env/core.env" 'MANAGEMENT_TLS_LOCAL_ROUTES=https://10.254.240.2:8443=127.0.0.1:24444'
assert_contains "${mtls_render}/rootless/midorivpn-core.container" 'Volume=/etc/midorivpn/management/client.key:/etc/midorivpn/management/client.key:ro,z'
sed '/^MANAGEMENT_TLS_CLIENT_KEY=/d' "${mtls_env}" > "${test_root}/management-mtls-incomplete.env"
chmod 0600 "${test_root}/management-mtls-incomplete.env"
if bash "${HOST_DIR}/render-quadlets.sh" --env-file "${test_root}/management-mtls-incomplete.env" --output-dir "${test_root}/management-mtls-incomplete-render" --runtime-dir "${runtime_dir}" > "${test_root}/management-mtls-incomplete.log" 2>&1; then
  fail "renderer accepted incomplete management mTLS identity"
fi
grep -Fq 'MANAGEMENT_TLS_CLIENT_KEY' "${test_root}/management-mtls-incomplete.log" ||
  fail "incomplete identity did not report the missing client key"
sed '/^MANAGEMENT_TLS_CLIENT_CERT=/d; /^MANAGEMENT_TLS_CLIENT_KEY=/d' "${mtls_env}" > "${test_root}/management-dial-incomplete.env"
chmod 0600 "${test_root}/management-dial-incomplete.env"
if bash "${HOST_DIR}/render-quadlets.sh" --env-file "${test_root}/management-dial-incomplete.env" --output-dir "${test_root}/management-dial-incomplete-render" --runtime-dir "${runtime_dir}" > "${test_root}/management-dial-incomplete.log" 2>&1; then
  fail "renderer accepted local routing without mTLS identity"
fi
grep -Fq 'MANAGEMENT_TLS_CLIENT_CERT' "${test_root}/management-dial-incomplete.log" ||
  fail "incomplete routing did not report missing client identity"
backend_env="${test_root}/management-backend.env"
cp "${mtls_env}" "${backend_env}"
cat >> "${backend_env}" <<'EOF'
MANAGEMENT_BACKEND_ADDR=127.0.0.1:24446
MANAGEMENT_BACKEND_TLS_CERT=/etc/midorivpn/management/backend-server.crt
MANAGEMENT_BACKEND_TLS_KEY=/etc/midorivpn/management/backend-server.key
MANAGEMENT_BACKEND_CLIENT_CA=/etc/midorivpn/management/ca.crt
MANAGEMENT_BACKEND_ALLOWED_CLIENT_URI=spiffe://vpn.astian.org/local-management/principal/backend-client
EOF
backend_render="${test_root}/management-backend-render"
bash "${HOST_DIR}/render-quadlets.sh" --env-file "${backend_env}" --output-dir "${backend_render}" --runtime-dir "${runtime_dir}" >/dev/null
assert_contains "${backend_render}/rootless/env/core.env" 'MANAGEMENT_BACKEND_ADDR=127.0.0.1:24446'
assert_contains "${backend_render}/rootless/midorivpn-core.container" 'Volume=/etc/midorivpn/management/backend-server.key:/etc/midorivpn/management/backend-server.key:ro,z'
[[ "$(grep -Fc 'Volume=/etc/midorivpn/management/ca.crt:/etc/midorivpn/management/ca.crt:ro,z' "${backend_render}/rootless/midorivpn-core.container")" == 1 ]] ||
  fail "shared local trust root is mounted more than once"
if bash "${HOST_DIR}/configure-nginx.sh" --env-file "${backend_env}" --render-only "${test_root}/backend-legacy-nginx" > "${test_root}/backend-legacy-nginx.log" 2>&1; then
  fail "legacy Nginx renderer accepted a protected-backend deployment"
fi
grep -Fq 'pod-owned PQ sidecars' "${test_root}/backend-legacy-nginx.log" ||
  fail "legacy Nginx rejection did not identify the required sidecar integration"
sidecar_env="${test_root}/pq-sidecar.env"
python3 -B - "${HOST_DIR}" "${backend_env}" "${sidecar_env}" <<'PY'
import importlib.util
from pathlib import Path
import sys
spec = importlib.util.spec_from_file_location("fixture", Path(sys.argv[1]) / "test_render_management_sidecars.py")
fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)
cfg = fixture.sidecars.load(Path(sys.argv[2]))
values = fixture.settings(base="/etc/midorivpn")
values.pop("CONTROL_NODE_PRIVATE_KEY")
values.pop("POSTGRES_RUNTIME_PASSWORD")
cfg.update(values)
Path(sys.argv[3]).write_text("".join(key + "=" + value + "\n" for key, value in cfg.items()))
Path(sys.argv[3]).chmod(0o600)
PY
sidecar_render="${test_root}/pq-sidecar-render"
bash "${HOST_DIR}/render-quadlets.sh" --env-file "${sidecar_env}" --output-dir "${sidecar_render}" --runtime-dir "${runtime_dir}" >/dev/null
assert_contains "${sidecar_render}/rootless/midorivpn.pod" 'PublishPort=10.254.240.1:8443:8443/tcp'
assert_contains "${sidecar_render}/rootless/midorivpn-core.container" 'Requires=midorivpn-pgbouncer.service midorivpn-management-pq.service'
assert_contains "${sidecar_render}/rootless/midorivpn-core.container" 'After=midorivpn-pgbouncer.service midorivpn-management-pq.service'
assert_contains "${sidecar_render}/rootless/midorivpn-management-pq.container" 'DropCapability=all'
if grep -Eq '2444[4567]|0[.]0[.]0[.]0:8443' "${sidecar_render}/rootless/midorivpn.pod"; then
  fail "internal sidecar/backend listeners were published"
fi
if grep -Eq 'ADMIN_PASSWORD|RUNTIME_PASSWORD|PRIVATE_KEY|EnvironmentFile=' "${sidecar_render}/rootless/midorivpn-management-pq.container"; then
  fail "application or database credentials reached sidecar unit"
fi
if grep -Eq 'PublishPort=.*24446|backend-client[.]key' "${backend_render}/rootless/midorivpn-core.container"; then
  fail "backend port or sidecar client private key exposed by Core unit"
fi
for bad_setting in \
  'MANAGEMENT_BACKEND_ADDR=0.0.0.0:24446' \
  'MANAGEMENT_BACKEND_ALLOWED_CLIENT_URI=spiffe://vpn.astian.org/local-management/principal/caller-client' \
  'MANAGEMENT_BACKEND_TLS_KEY='; do
  key="${bad_setting%%=*}"
  bad_env="${test_root}/bad-${key}.env"
  sed "/^${key}=/d" "${backend_env}" > "${bad_env}"
  printf '%s\n' "${bad_setting}" >> "${bad_env}"
  if bash "${HOST_DIR}/render-quadlets.sh" --env-file "${bad_env}" --output-dir "${test_root}/bad-${key}-render" --runtime-dir "${runtime_dir}" > "${test_root}/bad-${key}.log" 2>&1; then
    fail "renderer accepted unsafe management backend setting: ${key}"
  fi
done
quadlet_bin=''
for candidate in /usr/libexec/podman/quadlet /usr/lib/podman/quadlet; do
  if [[ -x "${candidate}" ]]; then
    quadlet_bin="${candidate}"
    break
  fi
done
if [[ -n "${quadlet_bin}" ]]; then
  QUADLET_UNIT_DIRS="${rendered}/rootless" "${quadlet_bin}" -user -dryrun > "${test_root}/quadlet-dryrun.txt" 2>&1 || {
    tail -n 160 "${test_root}/quadlet-dryrun.txt" >&2
    fail "Podman Quadlet rejected the rendered rootless units"
  }
  grep -Fq 'midorivpn-core.service' "${test_root}/quadlet-dryrun.txt" || fail "Quadlet did not generate the Core service"
  QUADLET_UNIT_DIRS="${sidecar_render}/rootless" "${quadlet_bin}" -user -dryrun > "${test_root}/pq-sidecar-quadlet.txt" 2>&1 || {
    tail -n 100 "${test_root}/pq-sidecar-quadlet.txt" >&2
    fail "Quadlet rejected PQ sidecar units"
  }
  grep -Fq 'midorivpn-management-pq.service' "${test_root}/pq-sidecar-quadlet.txt" || fail "sidecar service was not generated"
fi

mvp_env="${test_root}/mvp.env"
cp "${render_env}" "${mvp_env}"
install -d -m 0700 "${test_root}/mvp-tls"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -sha256 -nodes -days 1 \
  -subj '/CN=offline-render.example.test' -keyout "${test_root}/mvp-tls/server.key" \
  -out "${test_root}/mvp-tls/server.crt" > "${test_root}/mvp-tls/openssl.log" 2>&1
cat > "${test_root}/mvp-values.env" <<EOF
PROXY_PORT=8444
PROXY_HOST_PORT=18444
PROXY_SERVER_ID=10000000-0000-4000-8000-000000000001
TRANSPORT_CLUSTER_ID=20000000-0000-4000-8000-000000000001
DOMAIN=vpn.example.test
ACME_WEBROOT=/var/lib/midorivpn-acme
NGINX_VHOST_PATH=/etc/nginx/vhosts.d/midorivpn.conf
NGINX_STREAM_VHOST_PATH=/etc/nginx/stream.d/midorivpn-proxy.conf
MANAGEMENT_TLS_CERT=${test_root}/mvp-tls/server.crt
MANAGEMENT_TLS_KEY=${test_root}/mvp-tls/server.key
MANAGEMENT_TLS_CA=${test_root}/mvp-tls/server.crt
EOF
chmod 0600 "${test_root}/mvp-values.env"
bash "${HOST_DIR}/patch-env.sh" --env-file "${mvp_env}" --values-file "${test_root}/mvp-values.env" --backup-dir "${test_root}/mvp-value-backups" >/dev/null
bash "${HOST_DIR}/patch-env.sh" --env-file "${mvp_env}" --values-file "${ROOT}/deploy/mvp/wireguard-proxy.env.example" --backup-dir "${test_root}/mvp-policy-backups" >/dev/null
mvp_render="${test_root}/mvp-render"
bash "${HOST_DIR}/render-quadlets.sh" --env-file "${mvp_env}" --output-dir "${mvp_render}" --runtime-dir "${runtime_dir}" >/dev/null
assert_contains "${mvp_render}/rootless/midorivpn.pod" 'PublishPort=51820:51820/udp'
assert_contains "${mvp_render}/rootless/midorivpn.pod" 'PublishPort=127.0.0.1:18444:8444/tcp'
assert_contains "${mvp_render}/rootless/midorivpn.pod" 'PublishPort=127.0.0.1:8085:8085/tcp'
assert_contains "${mvp_render}/rootless/midorivpn.pod" 'PublishPort=127.0.0.1:5173:80/tcp'
for expected in PROXY_ENABLED=true PROXY_TLS_ENABLED=false PROXY_TLS_TERMINATED_BY_NGINX=true WSS_TUNNEL_ENABLED=false MASQUE_ENABLED=false NODE_EXTERNAL_TRANSPORTS=; do
  assert_contains "${mvp_render}/rootless/env/core.env" "${expected}"
done
[[ -f "${mvp_render}/rootless/midorivpn-control.container" ]] || fail "MVP omitted Control"
[[ -z "$(find "${mvp_render}/rootful" -type f -print -quit)" ]] || fail "MVP rendered a deferred rootful gateway"
[[ "$(grep -c '^PublishPort=' "${mvp_render}/rootless/midorivpn.pod")" == 4 ]] || fail "MVP exposed an unexpected pod port"
if grep -Fq '/run/midorivpn-health' "${mvp_render}/rootless/midorivpn-core.container"; then
  fail "MVP mounted a deferred external gateway health directory"
fi
if grep -Eq 'admin-secret|pool-secret|grafana-secret' "${mvp_render}/rootless/env/core.env"; then
  fail "MVP leaked privileged service credentials to Core"
fi
if [[ -n "${quadlet_bin}" ]]; then
  QUADLET_UNIT_DIRS="${mvp_render}/rootless" "${quadlet_bin}" -user -dryrun > "${test_root}/mvp-quadlet-dryrun.txt" 2>&1 || {
    tail -n 120 "${test_root}/mvp-quadlet-dryrun.txt" >&2
    fail "Podman Quadlet rejected the MVP units"
  }
fi

sed 's/^PROXY_TLS_TERMINATED_BY_NGINX=true$/PROXY_TLS_TERMINATED_BY_NGINX=false/' "${mvp_env}" > "${test_root}/mvp-plaintext.env"
chmod 0600 "${test_root}/mvp-plaintext.env"
if bash "${HOST_DIR}/render-quadlets.sh" --env-file "${test_root}/mvp-plaintext.env" --output-dir "${test_root}/mvp-plaintext-render" --runtime-dir "${runtime_dir}" > "${test_root}/mvp-plaintext.log" 2>&1; then
  fail "renderer accepted an enabled proxy without TLS"
fi
grep -Fq 'proxy requires TLS' "${test_root}/mvp-plaintext.log" || fail "plaintext proxy was not rejected for its TLS policy"
[[ ! -e "${test_root}/mvp-plaintext-render" ]] || fail "invalid proxy configuration left a deployment bundle"
sed 's/^PROXY_TLS_TERMINATED_BY_NGINX=true$/PROXY_TLS_TERMINATED_BY_NGINX=yes/' "${mvp_env}" > "${test_root}/mvp-invalid-tls.env"
chmod 0600 "${test_root}/mvp-invalid-tls.env"
if bash "${HOST_DIR}/render-quadlets.sh" --env-file "${test_root}/mvp-invalid-tls.env" --output-dir "${test_root}/mvp-invalid-tls-render" --runtime-dir "${runtime_dir}" > "${test_root}/mvp-invalid-tls.log" 2>&1; then
  fail "renderer accepted a malformed proxy TLS boolean"
fi
grep -Fq 'PROXY_TLS_TERMINATED_BY_NGINX must be true or false' "${test_root}/mvp-invalid-tls.log" || fail "malformed proxy TLS flag was not rejected for its boolean policy"
sed 's/^PROXY_TLS_ENABLED=false$/PROXY_TLS_ENABLED=true/' "${mvp_env}" > "${test_root}/mvp-no-tls-material.env"
chmod 0600 "${test_root}/mvp-no-tls-material.env"
if bash "${HOST_DIR}/render-quadlets.sh" --env-file "${test_root}/mvp-no-tls-material.env" --output-dir "${test_root}/mvp-no-tls-material-render" --runtime-dir "${runtime_dir}" > "${test_root}/mvp-no-tls-material.log" 2>&1; then
  fail "renderer accepted direct proxy TLS without certificate material"
fi
grep -Fq 'missing required environment value: PROXY_TLS_CERT' "${test_root}/mvp-no-tls-material.log" || fail "direct proxy TLS was not rejected for its missing certificate"

bash "${HOST_DIR}/configure-nginx.sh" --env-file "${mvp_env}" --render-only "${test_root}/mvp-nginx" >/dev/null
grep -Fq 'listen 8444 ssl;' "${test_root}/mvp-nginx/stream.conf" || fail "MVP ingress omitted proxy TLS"
grep -Fq 'server 127.0.0.1:18444;' "${test_root}/mvp-nginx/stream.conf" || fail "MVP proxy backend is not the declared loopback port"
grep -Fq 'ssl_protocols       TLSv1.3;' "${test_root}/mvp-nginx/stream.conf" || fail "MVP proxy weakened its TLS policy"
sed 's/^PROXY_TLS_ENABLED=false$/PROXY_TLS_ENABLED=true/' "${mvp_env}" > "${test_root}/mvp-double-tls.env"
chmod 0600 "${test_root}/mvp-double-tls.env"
if bash "${HOST_DIR}/configure-nginx.sh" --env-file "${test_root}/mvp-double-tls.env" --render-only "${test_root}/mvp-double-tls-nginx" > "${test_root}/mvp-double-tls.log" 2>&1; then
  fail "Nginx rendered a TLS backend behind its TLS termination template"
fi
grep -Fq 'Nginx stream TLS termination requires' "${test_root}/mvp-double-tls.log" || fail "proxy ingress was not rejected for its incompatible TLS mode"
[[ ! -e "${test_root}/mvp-double-tls-nginx" ]] || fail "incompatible proxy ingress left a rendered configuration"
for proxy_backend in 8444 08444; do
  collision_case="${test_root}/mvp-colliding-proxy-${proxy_backend}"
  sed "s/^PROXY_HOST_PORT=18444$/PROXY_HOST_PORT=${proxy_backend}/" "${mvp_env}" > "${collision_case}.env"
  chmod 0600 "${collision_case}.env"
  if bash "${HOST_DIR}/configure-nginx.sh" --env-file "${collision_case}.env" --render-only "${collision_case}-nginx" > "${collision_case}.log" 2>&1; then
    fail "Nginx accepted a proxy ingress/backend host port collision"
  fi
  grep -Fq 'proxy ingress and loopback backend must use different host ports' "${collision_case}.log" || fail "proxy collision was not rejected for its port policy"
  [[ ! -e "${collision_case}-nginx" ]] || fail "colliding proxy ingress left a rendered configuration"
done

masque_env="${test_root}/masque.env"
sed 's/^MASQUE_ENABLED=false$/MASQUE_ENABLED=true/' "${render_env}" > "${masque_env}"
cat >> "${masque_env}" <<'EOF'
MASQUE_TLS_CERT=/etc/letsencrypt/live/vpn.example.test/fullchain.pem
MASQUE_TLS_KEY=/etc/letsencrypt/live/vpn.example.test/privkey.pem
MASQUE_URI_TEMPLATE=https://vpn.example.test/masque{?target_host,target_port}
MASQUE_SERVER_ID=10000000-0000-4000-8000-000000000001
TRANSPORT_CLUSTER_ID=20000000-0000-4000-8000-000000000001
EOF
chmod 0600 "${masque_env}"
bash "${HOST_DIR}/render-quadlets.sh" --env-file "${masque_env}" --output-dir "${test_root}/masque-render" --runtime-dir "${runtime_dir}" >/dev/null
grep -Fq 'PublishPort=8443:443/udp' "${test_root}/masque-render/rootless/midorivpn.pod" || fail "rootless MASQUE port translation is incorrect"

gateway_env="${test_root}/gateways.env"
sed -e 's/^OPENVPN_ENABLED=false$/OPENVPN_ENABLED=true/' -e 's/^IKEV2_ENABLED=false$/IKEV2_ENABLED=true/' "${render_env}" > "${gateway_env}"
cat >> "${gateway_env}" <<EOF
OPENVPN_IMAGE=registry.example.test/midori/openvpn:${tag_a}
IKEV2_IMAGE=registry.example.test/midori/ikev2:${tag_a}
EOF
chmod 0600 "${gateway_env}"
bash "${HOST_DIR}/render-quadlets.sh" --env-file "${gateway_env}" --output-dir "${test_root}/gateway-render" --runtime-dir "${runtime_dir}" >/dev/null
[[ -f "${test_root}/gateway-render/rootful/midorivpn-openvpn.container" ]] || fail "OpenVPN rootful unit was not rendered"
[[ -f "${test_root}/gateway-render/rootful/midorivpn-ikev2.container" ]] || fail "IKEv2 rootful unit was not rendered"
if [[ -n "${quadlet_bin}" ]]; then
  QUADLET_UNIT_DIRS="${test_root}/gateway-render/rootful" "${quadlet_bin}" -dryrun > "${test_root}/rootful-quadlet-dryrun.txt" 2>&1 || {
    tail -n 120 "${test_root}/rootful-quadlet-dryrun.txt" >&2
    fail "Podman Quadlet rejected the rendered rootful gateway units"
  }
fi

regional_env="${test_root}/regional.env"
cat > "${regional_env}" <<EOF
DEPLOYMENT_PROFILE=core-node
CORE_NODE_NAME=regional-one
APP_ENV=production
CORE_IMAGE=registry.example.test/midori/core:${tag_a}
POD_INFRA_IMAGE=registry.example.test/base/pause:3.10.1
REDIS_IMAGE=registry.example.test/base/redis:8.2.1-alpine
REDIS_PASSWORD=regional-redis-secret
REDIS_DB=0
VPN_CORE_PORT=8085
VPN_CORE_HOST_PORT=8085
WG_PORT=51820
WG_INTERFACE=wg0
WG_SUBNET=10.89.0.0/24
WG_CONFIG_DIR=/etc/wireguard
WG_ENDPOINT=regional.example.test
VPN_DNS=1.1.1.1
NODE_AUTHORIZED_KEYS=control-key=public-key
NODE_AUTH_REDIS_URL=redis://:regional-redis-secret@127.0.0.1:6379/0
TRANSPORT_TOKEN_ISSUER=https://vpn.example.test
TRANSPORT_TOKEN_AUTHORIZED_KEYS=control-key=public-key
TRANSPORT_CLUSTER_ID=20000000-0000-4000-8000-000000000001
ALLOW_LEGACY_HMAC_TRANSPORT_TOKENS=false
PUBLIC_BASE_URL=https://regional.example.test
CORS_ALLOWED_ORIGINS=https://vpn.example.test
EXTENSION_CALLBACK_PATH=/extension/callback
CORE_TLS_SKIP_VERIFY=false
CORE_ALLOW_INSECURE_HTTP=false
RATE_LIMIT_RPS=20
RATE_LIMIT_BURST=40
CONNECT_RATE_LIMIT_RPS=2
CONNECT_RATE_LIMIT_BURST=4
MAX_DEVICES_PER_USER=100
PROXY_ENABLED=false
PROXY_PORT=8443
PROXY_MAX_CONNS_PER_USER=10
PROXY_TLS_ENABLED=false
PROXY_TLS_TERMINATED_BY_NGINX=true
WSS_TUNNEL_ENABLED=false
WSS_TUNNEL_MAX_CLIENTS=100
MASQUE_ENABLED=false
MASQUE_PORT=443
MASQUE_MAX_CLIENTS=100
WS_MAX_GLOBAL=1000
WS_MAX_FREE=2
WS_MAX_BASIC=5
WS_MAX_MEDIUM=10
WS_MAX_PRO=20
WS_MAX_ADMIN=50
NODE_CONTROL_URL=https://vpn.example.test
CORE_NODE_ID=30000000-0000-4000-8000-000000000001
CORE_NODE_STATE_DIR=/var/lib/midorivpn-node
CORE_NODE_STATE_HOST_DIR=/home/midorivpn/state/regional-one
CORE_NODE_ENROLLMENT_TOKEN_FILE=/var/lib/midorivpn-node/enrollment-token
CORE_NODE_MAX_PEERS=100
OBSERVABILITY_MTLS_PORT=9443
OBSERVABILITY_HOST_BIND=10.0.0.2
OBSERVABILITY_TLS_CERT=/etc/midorivpn/observability/server.crt
OBSERVABILITY_TLS_KEY=/etc/midorivpn/observability/server.key
OBSERVABILITY_CLIENT_CA=/etc/midorivpn/observability/ca.crt
OBSERVABILITY_ALLOWED_CLIENT_URI=spiffe://midorivpn/observability/prometheus
MANAGEMENT_HOST_BIND=10.254.240.2
MANAGEMENT_PEER_ADDRESS=10.254.240.1
MANAGEMENT_HTTPS_PORT=8443
MANAGEMENT_TLS_CERT=/etc/midorivpn/management/server.crt
MANAGEMENT_TLS_KEY=/etc/midorivpn/management/server.key
MANAGEMENT_TLS_CA=/etc/midorivpn/management/ca.crt
OPENVPN_ENABLED=false
IKEV2_ENABLED=false
EOF
chmod 0600 "${regional_env}"
regional_variables="${test_root}/regional-variables.env"
regional_secrets="${test_root}/regional-secrets.env"
: > "${regional_variables}"
: > "${regional_secrets}"
while IFS='=' read -r key value; do
  if [[ "${key}" == CORE_IMAGE || "${key}" == CONTROL_IMAGE ]]; then
    continue
  fi
  classification="$(jq -er --arg key "${key}" '.managed_env[$key]' "${ROOT}/deploy/ci/environment-map.json")"
  if [[ "${classification}" == secret ]]; then
    printf '%s=%s\n' "${key}" "${value}" >> "${regional_secrets}"
  else
    printf '%s=%s\n' "${key}" "${value}" >> "${regional_variables}"
  fi
done < "${regional_env}"
chmod 0600 "${regional_variables}" "${regional_secrets}"
bash "${ROOT}/scripts/release/compose-deployment-values.sh" \
  --variables-file "${regional_variables}" --secrets-file "${regional_secrets}" \
  --core-image "registry.example.test/midori/core:${tag_a}" \
  --control-image "registry.example.test/midori/control:${tag_a}" \
  --output "${test_root}/regional-composed.env" >/dev/null
if grep -q '^CONTROL_IMAGE=' "${test_root}/regional-composed.env"; then
  fail "regional Actions composition injected Control"
fi
bash "${HOST_DIR}/render-quadlets.sh" --env-file "${test_root}/regional-composed.env" --output-dir "${test_root}/regional-render" --runtime-dir "${runtime_dir}" >/dev/null
[[ -f "${test_root}/regional-render/rootless/midorivpn-core.container" ]] || fail "regional render lacks Core"
[[ ! -f "${test_root}/regional-render/rootless/midorivpn-postgres.container" ]] || fail "regional render contains PostgreSQL"
[[ ! -f "${test_root}/regional-render/rootless/midorivpn-control.container" ]] || fail "regional render contains Control"
cp "${regional_env}" "${test_root}/regional-secret.env"
printf 'CONTROL_DATA_ENCRYPTION_KEY=must-not-leave-principal\n' >> "${test_root}/regional-secret.env"
chmod 0600 "${test_root}/regional-secret.env"
if bash "${HOST_DIR}/render-quadlets.sh" --env-file "${test_root}/regional-secret.env" --output-dir "${test_root}/bad-regional" --runtime-dir "${runtime_dir}" >/dev/null 2>&1; then
  fail "regional renderer accepted a principal-only secret"
fi

bad_image_cases=(
  'registry.example.test/midori/core@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
  'registry.example.test/midori/core:latest'
  'registry.example.test/midori/core:stable'
  'registry.example.test/midori/core'
)
bad_image_index=0
for bad_image in "${bad_image_cases[@]}"; do
  bad_image_index=$((bad_image_index + 1))
  bad_env="${test_root}/bad-image-${bad_image_index}.env"
  sed "s|CORE_IMAGE=registry.example.test/midori/core:${tag_a}|CORE_IMAGE=${bad_image}|" "${render_env}" > "${bad_env}"
  chmod 0600 "${bad_env}"
  if bash "${HOST_DIR}/render-quadlets.sh" --env-file "${bad_env}" --output-dir "${bad_env}.rendered" --runtime-dir "${runtime_dir}" >/dev/null 2>&1; then
    fail "renderer accepted invalid runtime image reference: ${bad_image}"
  fi
done

fake_bin="${test_root}/bin"
install -d -m 0700 "${fake_bin}"
cat > "${fake_bin}/curl" <<'EOF'
#!/usr/bin/env bash
set -eu
headers=''
body=''
write_out=false
while (($#)); do
  case "$1" in
    --dump-header) headers="$2"; shift 2 ;;
    --output) body="$2"; shift 2 ;;
    --write-out) write_out=true; shift 2 ;;
    --max-time) shift 2 ;;
    --fail|--silent|--show-error) shift ;;
    *) shift ;;
  esac
done
if [[ "${FAKE_EDGE_MODE:-good}" == html ]]; then
  printf 'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nCache-Control: no-cache\r\n\r\n' > "${headers}"
  printf '<html>SPA</html>' > "${body}"
  [[ "${write_out}" == false ]] || printf 200
else
  printf 'HTTP/1.1 204 No Content\r\nCache-Control: no-store\r\n\r\n' > "${headers}"
  : > "${body}"
  [[ "${write_out}" == false ]] || printf 204
fi
EOF
chmod 0700 "${fake_bin}/curl"
PATH="${fake_bin}:${PATH}" FAKE_EDGE_MODE=good bash "${HOST_DIR}/healthcheck.sh" --edge-url https://vpn.example.test/.well-known/midorivpn/edge-health --skip-units >/dev/null
if PATH="${fake_bin}:${PATH}" FAKE_EDGE_MODE=html bash "${HOST_DIR}/healthcheck.sh" --edge-url https://vpn.example.test/.well-known/midorivpn/edge-health --skip-units >/dev/null 2>&1; then
  fail "health gate accepted a SPA HTML 200"
fi

cat > "${fake_bin}/systemctl" <<'EOF'
#!/usr/bin/env sh
exit 0
EOF
chmod 0700 "${fake_bin}/systemctl"
extra_bundle="${test_root}/extra-bundle"
cp -a "${rendered}" "${extra_bundle}"
printf '[Container]\nImage=registry.example.test/evil:%s\n' "${tag_a}" > "${extra_bundle}/rootless/unmanifested.container"
chmod 0600 "${extra_bundle}/rootless/unmanifested.container"
if PATH="${fake_bin}:${PATH}" bash "${HOST_DIR}/install-quadlets.sh" --bundle "${extra_bundle}" --target-dir "${test_root}/bad-install/midorivpn" --backup-root "${test_root}/bad-backups" --no-start >/dev/null 2>&1; then
  fail "installer accepted an unmanifested unit"
fi
target="${test_root}/installed/midorivpn"
backup_root="${test_root}/install-backups"
install -d -m 0700 "${target}"
printf 'old\n' > "${target}/old.container"
chmod 0600 "${target}/old.container"
PATH="${fake_bin}:${PATH}" bash "${HOST_DIR}/install-quadlets.sh" --bundle "${rendered}" --target-dir "${target}" --backup-root "${backup_root}" --backup-record "${test_root}/unit-backup-record" --no-start >/dev/null
[[ -f "${target}/midorivpn-core.container" ]] || fail "installer did not place rendered units"
backup_dir="$(find "${backup_root}" -mindepth 1 -maxdepth 1 -type d -print -quit)"
[[ "$(<"${test_root}/unit-backup-record")" == "${backup_dir}" ]] || fail "installer did not record the exact rollback snapshot"
[[ -f "${backup_dir}/previous/old.container" ]] || fail "installer did not retain the previous unit tree"
PATH="${fake_bin}:${PATH}" bash "${HOST_DIR}/rollback.sh" --backup-dir "${backup_dir}" --target-dir "${target}" >/dev/null
[[ -f "${target}/old.container" ]] || fail "rollback did not restore the prior unit tree"
[[ ! -f "${target}/midorivpn-core.container" ]] || fail "rollback retained the replacement unit tree"

printf 'Host deployment tests passed.\n'
