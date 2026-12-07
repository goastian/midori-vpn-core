#!/usr/bin/env bash
# Read only the expected public certificates; never open private keys.
set -Eeuo pipefail
case "${1:-}" in
  principal)
    role=principal
    extra=(management-local/to-regional-server.crt observability/prometheus.crt)
    ;;
  regional) role=regional; extra=() ;;
  *) printf 'Expected principal or regional certificate profile.\n' >&2; exit 2 ;;
esac
root="${2:-/opt/midorivpn/.config/midorivpn/pki}"
files=(
  "management-pq/${role}-client.crt" "management-pq/${role}-server.crt"
  management-local/backend-client.crt management-local/backend-server.crt
  management-local/caller-client.crt management-local/to-principal-server.crt
  observability/server.crt
  management-pq/root.crt management-local/root.crt observability/root.crt
  "${extra[@]}"
)
failed=0
for relative in "${files[@]}"; do
  cert="${root}/${relative}"
  if ! expiry="$(openssl x509 -in "${cert}" -noout -enddate 2>/dev/null)"; then
    printf '<3>MidoriVPN %s: missing or unreadable certificate %s\n' "${role}" "${relative}" >&2
    failed=1
  elif ! openssl x509 -in "${cert}" -noout -checkend 604800 >/dev/null; then
    printf '<3>MidoriVPN %s: certificate %s expires within 7 days or is expired (%s)\n' "${role}" "${relative}" "${expiry#notAfter=}" >&2
    failed=1
  elif ! openssl x509 -in "${cert}" -noout -checkend 1209600 >/dev/null; then
    printf '<4>MidoriVPN %s: certificate %s expires within 14 days (%s)\n' "${role}" "${relative}" "${expiry#notAfter=}" >&2
  else
    printf 'MidoriVPN %s: %s valid until %s\n' "${role}" "${relative}" "${expiry#notAfter=}"
  fi
done
exit "${failed}"
