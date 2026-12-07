#!/usr/bin/env bash
# Invoked by systemd ExecStartPost, never accept "running" as healthy.
set -Eeuo pipefail
[[ $# == 1 && "$1" =~ ^[A-Za-z0-9_.-]+$ ]] || exit 2
container="$1"
for ((attempt=0; attempt<90; attempt++)); do
  state="$(/usr/bin/podman --cgroup-manager=systemd inspect --format '{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{end}}' "${container}")"
  case "${state}" in
    'running healthy') exit 0 ;;
    'running starting'|'running unhealthy')
      # Run a real check now rather than waiting for the first configured tick.
      # A failing check is expected while the application is initializing.
      if /usr/bin/podman --cgroup-manager=systemd healthcheck run "${container}" >/dev/null 2>&1; then
        continue
      fi
      ;;
    *)
      printf 'Container %s cannot become healthy (state: %s).\n' "${container}" "${state}" >&2
      exit 1
      ;;
  esac
  sleep 1
done
printf 'Container %s did not become healthy before its readiness deadline.\n' "${container}" >&2
exit 1
