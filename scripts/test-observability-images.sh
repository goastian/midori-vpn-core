#!/usr/bin/env bash
# Local disposable acceptance for rebuilt images, not production Core/fleet
# acceptance. The metrics endpoint is explicitly an isolated nginx TLS fixture.
set -Eeuo pipefail
umask 077
: "${PROMETHEUS_IMAGE:?Set the reviewed local Prometheus candidate}"
: "${GRAFANA_IMAGE:?Set the reviewed local Grafana candidate}"
: "${FIXTURE_IMAGE:?Set the reviewed nginx/OpenSSL fixture image}"
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
temporary_root="${TMPDIR:-/tmp}"
[[ ! -d /tmp/opencode ]] || temporary_root=/tmp/opencode
work="$(mktemp -d "${temporary_root}/midori-observability-images.XXXXXX")"
pod="midori-observability-images-$$"
pod_created=false
network_created=false
volume_created=false
prometheus_volume_created=false
prometheus_created=false
grafana_created=false
metrics_created=false
cleanup() {
  local status=$? failed=false
  trap - EXIT
  set +e
  if [[ "${status}" != 0 && "${pod_created}" == true ]]; then
    if [[ "${metrics_created}" == true ]]; then podman logs "${pod}-metrics"; fi
    if [[ "${prometheus_created}" == true ]]; then podman logs "${pod}-prometheus"; fi
    if [[ "${grafana_created}" == true ]]; then podman logs "${pod}-grafana"; fi
  fi
  if [[ "${grafana_created}" == true ]]; then podman rm -f "${pod}-grafana" >/dev/null || failed=true; fi
  if [[ "${prometheus_created}" == true ]]; then podman rm -f "${pod}-prometheus" >/dev/null || failed=true; fi
  if [[ "${pod_created}" == true ]]; then podman pod rm -f "${pod}" >/dev/null || failed=true; fi
  if [[ "${volume_created}" == true ]]; then podman volume rm "${pod}-grafana" >/dev/null || failed=true; fi
  if [[ "${prometheus_volume_created}" == true ]]; then podman volume rm "${pod}-prometheus" >/dev/null || failed=true; fi
  if [[ "${network_created}" == true ]]; then podman network rm "${pod}-net" >/dev/null || failed=true; fi
  rm -f -- "${work}/ca.key" "${work}/server.key" "${work}/client.key" "${work}/unauthorized.key" || failed=true
  [[ "${failed}" == false ]] || exit 1
  printf 'Disposable evidence retained in %s\n' "${work}"
  exit "${status}"
}
trap cleanup EXIT
openssl req -new -x509 -newkey ed25519 -noenc -days 1 -subj /CN=disposable-metrics-CA \
  -keyout "${work}/ca.key" -out "${work}/ca.crt" \
  -addext basicConstraints=critical,CA:TRUE,pathlen:0 \
  -addext keyUsage=critical,keyCertSign,cRLSign >/dev/null 2>&1
for name in server client unauthorized; do
  openssl req -new -newkey ed25519 -noenc -subj "/CN=disposable-${name}" \
    -keyout "${work}/${name}.key" -out "${work}/${name}.csr" >/dev/null 2>&1
  if [[ "${name}" == server ]]; then
    printf 'basicConstraints=critical,CA:FALSE\nextendedKeyUsage=critical,serverAuth\nsubjectAltName=IP:127.0.0.1,DNS:midorivpn-core\n' > "${work}/leaf.ext"
  else
    identity="${name}"
    [[ "${name}" != client ]] || identity=prometheus
    printf 'basicConstraints=critical,CA:FALSE\nextendedKeyUsage=critical,clientAuth\nsubjectAltName=URI:spiffe://midorivpn/observability/%s\n' "${identity}" > "${work}/leaf.ext"
  fi
  openssl x509 -req -in "${work}/${name}.csr" -CA "${work}/ca.crt" -CAkey "${work}/ca.key" \
    -set_serial "0x$(openssl rand -hex 16)" -days 1 -extfile "${work}/leaf.ext" \
    -out "${work}/${name}.crt" >/dev/null 2>&1
done
serial="$(openssl x509 -in "${work}/client.crt" -noout -serial)"
serial="${serial#serial=}"
cat > "${work}/nginx.conf" <<EOF
pid /tmp/nginx.pid;
master_process off;
user root root;
error_log /dev/stderr warn;
events {}
http {
  access_log off;
  client_body_temp_path /tmp/client_body;
  proxy_temp_path /tmp/proxy;
  fastcgi_temp_path /tmp/fastcgi;
  uwsgi_temp_path /tmp/uwsgi;
  scgi_temp_path /tmp/scgi;
  map \$ssl_client_serial \$approved { default 0; "${serial}" 1; }
  server {
    listen 24443 ssl;
    ssl_protocols TLSv1.3;
    ssl_certificate /pki/server.crt;
    ssl_certificate_key /pki/server.key;
    ssl_client_certificate /pki/ca.crt;
    ssl_verify_client on;
    if (\$approved = 0) { return 403; }
    location = /metrics {
      default_type text/plain;
      return 200 "# TYPE midori_fixture gauge\nmidori_fixture 7\n";
    }
    location / { return 404; }
  }
}
EOF
cat > "${work}/prometheus.yml" <<'EOF'
global:
  scrape_interval: 1s
  evaluation_interval: 1s
scrape_configs:
  - job_name: disposable-mtls-fixture
    scheme: https
    static_configs:
      - targets: ['midorivpn-core:24443']
    tls_config:
      ca_file: /pki/ca.crt
      cert_file: /pki/client.crt
      key_file: /pki/client.key
      min_version: TLS13
EOF
cp "${ROOT}/deploy/observability/grafana-datasource.yml.template" "${work}/datasource.yml"
cat > "${work}/dashboard-provider.yml" <<'EOF'
apiVersion: 1
providers:
  - name: midorivpn
    orgId: 1
    folder: MidoriVPN
    type: file
    options:
      path: /var/lib/grafana/dashboards
EOF
chmod 0644 "${work}/datasource.yml" "${work}/dashboard-provider.yml"
podman network create --internal "${pod}-net" >/dev/null
network_created=true
podman pod create --name "${pod}" --infra-image registry.k8s.io/pause:3.10.1 \
  --network "${pod}-net" --network-alias=midorivpn-core -p 127.0.0.1::24443 >/dev/null
pod_created=true
podman volume create "${pod}-grafana" >/dev/null
volume_created=true
podman volume create "${pod}-prometheus" >/dev/null
prometheus_volume_created=true
podman run -d --pull=never --pod "${pod}" --name "${pod}-metrics" \
  --cap-drop=ALL --read-only --security-opt=no-new-privileges \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
  -v "${work}:/pki:ro,z" "${FIXTURE_IMAGE}" \
  -c /pki/nginx.conf -g 'daemon off;' >/dev/null
metrics_created=true
podman run --rm --pull=never --pod "${pod}" --user 0 -v "${work}:/pki:ro,z" \
  --entrypoint /bin/promtool "${PROMETHEUS_IMAGE}" check config /pki/prometheus.yml
podman run --rm --pull=never --pod "${pod}" -v "${ROOT}/deploy/observability/alerts.yml:/alerts.yml:ro,z" \
  --entrypoint /bin/promtool "${PROMETHEUS_IMAGE}" check rules /alerts.yml
podman run -d --pull=never --network "${pod}-net" --network-alias=midorivpn-prometheus \
  -p 127.0.0.1::9090 --name "${pod}-prometheus" \
  --cap-drop=ALL --read-only --security-opt=no-new-privileges --user 0 \
  -v "${pod}-prometheus:/prometheus:U,Z" \
  -v "${work}:/pki:ro,z" "${PROMETHEUS_IMAGE}" \
  --config.file=/pki/prometheus.yml --storage.tsdb.path=/prometheus >/dev/null
prometheus_created=true
podman run -d --pull=never --network "${pod}-net" \
  -p 127.0.0.1::3000 --name "${pod}-grafana" \
  --cap-drop=ALL --read-only --security-opt=no-new-privileges \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=32m \
  -v "${pod}-grafana:/var/lib/grafana:U,Z" \
  -v "${work}/datasource.yml:/etc/grafana/provisioning/datasources/midorivpn.yml:ro,z" \
  -v "${work}/dashboard-provider.yml:/etc/grafana/provisioning/dashboards/midorivpn.yml:ro,z" \
  -v "${ROOT}/deploy/grafana/midori-vpn-dashboard.json:/var/lib/grafana/dashboards/midorivpn.json:ro,z" \
  -e GF_SECURITY_ADMIN_USER=disposable-admin -e GF_SECURITY_ADMIN_PASSWORD=disposable-test-only \
  -e GF_ANALYTICS_REPORTING_ENABLED=false -e GF_ANALYTICS_CHECK_FOR_UPDATES=false \
  -e GF_ANALYTICS_CHECK_FOR_PLUGIN_UPDATES=false -e GF_PLUGINS_PREINSTALL_DISABLED=true \
  -e GF_PLUGINS_PREINSTALL_AUTO_UPDATE=false -e GF_DATABASE_WAL=true \
  "${GRAFANA_IMAGE}" >/dev/null
grafana_created=true
infra="$(podman pod inspect "${pod}" --format '{{.InfraContainerID}}')"
prometheus_url="http://$(podman port "${pod}-prometheus" 9090/tcp)"
grafana_url="http://$(podman port "${pod}-grafana" 3000/tcp)"
metrics_url="https://$(podman port "${infra}" 24443/tcp)/metrics"
wait_url() {
  local url="$1" success=false
  for _ in {1..180}; do
    if curl --silent --fail "${url}" > "${work}/last-health.json"; then success=true; break; fi
    sleep 1
  done
  [[ "${success}" == true ]]
}
wait_url "${prometheus_url}/-/ready"
wait_url "${grafana_url}/api/health"
for observer in "${pod}-prometheus" "${pod}-grafana"; do
  [[ "$(podman exec "${observer}" sh -c "grep '^CapEff:' /proc/1/status" | awk '{print $2}')" == 0000000000000000 ]]
  [[ "$(podman exec "${observer}" sh -c "grep '^NoNewPrivs:' /proc/1/status" | awk '{print $2}')" == 1 ]]
done
[[ "$(podman exec "${pod}-prometheus" id -u)" == 0 ]]
[[ "$(podman exec "${pod}-grafana" id -u)" == 472 ]]
curl --silent --show-error --fail --cacert "${work}/ca.crt" --cert "${work}/client.crt" \
  --key "${work}/client.key" "${metrics_url}" | grep -qx 'midori_fixture 7'
success=false
for _ in {1..30}; do
  curl --silent --show-error --fail --get --data-urlencode query=midori_fixture \
    "${prometheus_url}/api/v1/query" > "${work}/query.json"
  if jq -e '.status=="success" and .data.result[0].value[1]=="7"' "${work}/query.json" >/dev/null; then success=true; break; fi
  sleep 1
done
if [[ "${success}" != true ]]; then
  curl --silent --show-error --fail "${prometheus_url}/api/v1/targets"
  printf 'FAIL: the authorized mTLS fixture was not scraped.\n' >&2
  exit 1
fi
# SAN verification uses the certificate's IP, not an insecure TLS bypass.
curl --silent --show-error --fail --cacert "${work}/ca.crt" --cert "${work}/client.crt" \
  --key "${work}/client.key" "${metrics_url}" | grep -qx 'midori_fixture 7'
[[ "$(curl --silent --cacert "${work}/ca.crt" -o /dev/null -w '%{http_code}' "${metrics_url}")" != 200 ]]
[[ "$(curl --silent --cacert "${work}/ca.crt" --cert "${work}/unauthorized.crt" \
  --key "${work}/unauthorized.key" -o /dev/null -w '%{http_code}' "${metrics_url}")" == 403 ]]
curl --silent --show-error --fail -u disposable-admin:disposable-test-only --get \
  --data-urlencode query=midori_fixture \
  "${grafana_url}/api/datasources/proxy/uid/midorivpn-prometheus/api/v1/query" > "${work}/grafana-query.json"
jq -e '.status=="success" and .data.result[0].value[1]=="7"' "${work}/grafana-query.json" >/dev/null
dashboard_uid="$(jq -er .uid "${ROOT}/deploy/grafana/midori-vpn-dashboard.json")"
curl --silent --show-error --fail -u disposable-admin:disposable-test-only \
  "${grafana_url}/api/dashboards/uid/${dashboard_uid}" > "${work}/dashboard.json"
jq -e '.dashboard.panels|length>=6' "${work}/dashboard.json" >/dev/null
[[ "$(curl --silent -o /dev/null -w '%{http_code}' "${grafana_url}/api/datasources")" == 401 ]]
curl --silent --show-error --fail "${prometheus_url}/query" > "${work}/prometheus-ui.html"
grep -Eiq '<html|<!doctype' "${work}/prometheus-ui.html"
podman restart "${pod}-prometheus" "${pod}-grafana" >/dev/null
wait_url "${prometheus_url}/-/ready"
wait_url "${grafana_url}/api/health"
success=false
for _ in {1..30}; do
  curl --silent --show-error --fail "${prometheus_url}/api/v1/targets" > "${work}/restarted-targets.json"
  if jq -e 'any(.data.activeTargets[]; .health=="up")' "${work}/restarted-targets.json" >/dev/null; then success=true; break; fi
  sleep 1
done
[[ "${success}" == true ]]
curl --silent --show-error --fail -u disposable-admin:disposable-test-only \
  "${grafana_url}/api/dashboards/uid/${dashboard_uid}" > "${work}/restarted-dashboard.json"
jq -e '.dashboard.panels|length>=6' "${work}/restarted-dashboard.json" >/dev/null
printf 'PASS separate-network Prometheus/Grafana: private DNS, rules, TLS1.3 mTLS scrape, query, provisioned datasource/dashboard, anonymous rejection and embedded UI.\n'
