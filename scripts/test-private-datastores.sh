#!/usr/bin/env bash
# Disposable local kernel/runtime check of the rendered least-privilege model.
set -Eeuo pipefail
umask 077
: "${POSTGRES_IMAGE:?Set the reviewed local PostgreSQL candidate}"
: "${REDIS_IMAGE:?Set the reviewed local Redis candidate}"
[[ "$(id -u)" != 0 ]] || { printf 'Run with rootless Podman, not as root.\n' >&2; exit 1; }
suffix="$$-${RANDOM}"
pg="midorivpn-pg-private-test-${suffix}"
redis="midorivpn-redis-private-test-${suffix}"
pg_volume="${pg}-data"
redis_volume="${redis}-data"
password="disposable-test-${RANDOM}-${RANDOM}"
created_pg=false
created_redis=false
cleanup() {
  local status=$? failed=false
  trap - EXIT
  set +e
  if [[ "${created_pg}" == true ]]; then
    podman rm -f "${pg}" >/dev/null || failed=true
  fi
  if [[ "${created_redis}" == true ]]; then
    podman rm -f "${redis}" >/dev/null || failed=true
  fi
  podman volume rm "${pg_volume}" "${redis_volume}" >/dev/null || failed=true
  [[ "${failed}" == false ]] || exit 1
  exit "${status}"
}
podman volume create "${pg_volume}" >/dev/null
podman volume create "${redis_volume}" >/dev/null
trap cleanup EXIT
podman run -d --name "${pg}" --network=none --cap-drop=ALL \
  --security-opt=no-new-privileges --user postgres \
  -e POSTGRES_USER=midori_test -e POSTGRES_DB=midori_test \
  -e "POSTGRES_PASSWORD=${password}" \
  -e POSTGRES_INITDB_ARGS='--auth-host=scram-sha-256 --auth-local=scram-sha-256' \
  -v "${pg_volume}:/var/lib/postgresql:U,Z" "${POSTGRES_IMAGE}" \
  postgres -c password_encryption=scram-sha-256 >/dev/null
created_pg=true
podman run -d --name "${redis}" --network=none --cap-drop=ALL \
  --security-opt=no-new-privileges --read-only --user redis \
  --tmpfs /run:rw,noexec,nosuid,nodev,size=8m \
  -e "REDIS_PASSWORD=${password}" -v "${redis_volume}:/data:U,Z" \
  "${REDIS_IMAGE}" sh -ceu 'exec redis-server --requirepass "$REDIS_PASSWORD"' >/dev/null
created_redis=true
ready=false
for _ in {1..60}; do
  if podman exec "${pg}" sh -ceu \
    'PGPASSWORD="$POSTGRES_PASSWORD" psql -h 127.0.0.1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Atqc "SELECT 1"' |
    grep -qx 1; then
    ready=true
    break
  fi
  sleep 1
done
[[ "${ready}" == true ]] || { podman logs "${pg}"; exit 1; }
for container in "${pg}" "${redis}"; do
  [[ "$(podman exec "${container}" sh -c "grep '^CapEff:' /proc/1/status" | awk '{print $2}')" == 0000000000000000 ]]
  [[ "$(podman exec "${container}" sh -c "grep '^NoNewPrivs:' /proc/1/status" | awk '{print $2}')" == 1 ]]
  [[ -z "$(podman port "${container}")" ]]
done
podman exec "${redis}" sh -ceu 'REDISCLI_AUTH="$REDIS_PASSWORD" redis-cli ping' | grep -qx PONG
podman exec "${redis}" redis-cli ping | grep -Fq NOAUTH
podman exec "${redis}" sh -ceu 'REDISCLI_AUTH="$REDIS_PASSWORD" redis-cli SET persistence-check retained' | grep -qx OK
if podman exec "${pg}" sh -ceu \
  'PGPASSWORD=incorrect psql -h 127.0.0.1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Atqc "SELECT 1"' >/dev/null 2>&1; then
  printf 'Unauthenticated database access unexpectedly succeeded.\n' >&2
  exit 1
fi
podman stop "${pg}" "${redis}" >/dev/null
for container in "${pg}" "${redis}"; do
  [[ "$(podman inspect "${container}" --format '{{.State.ExitCode}}')" == 0 ]]
done
podman start "${pg}" "${redis}" >/dev/null
ready=false
for _ in {1..60}; do
  if podman exec "${pg}" sh -ceu \
    'PGPASSWORD="$POSTGRES_PASSWORD" psql -h 127.0.0.1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Atqc "SELECT 1"' |
    grep -qx 1; then ready=true; break; fi
  sleep 1
done
[[ "${ready}" == true ]]
podman exec "${redis}" sh -ceu 'REDISCLI_AUTH="$REDIS_PASSWORD" redis-cli ping' | grep -qx PONG
podman exec "${redis}" sh -ceu 'REDISCLI_AUTH="$REDIS_PASSWORD" redis-cli GET persistence-check' | grep -qx retained
printf 'PASS rootless private datastore initialization, authentication, zero capabilities, graceful stop and persisted restart.\n'
