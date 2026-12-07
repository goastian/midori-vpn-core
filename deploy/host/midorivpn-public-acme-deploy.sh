#!/usr/bin/env bash
# Dedicated deploy hook: never renew or change unrelated host certificates.
set -Eeuo pipefail
case "${RENEWED_LINEAGE:-}" in
  /etc/letsencrypt/live/midorivpn-principal|/etc/letsencrypt/live/midorivpn-proxy) ;;
  *) printf 'Unexpected renewal lineage; refusing nginx reload.\n' >&2; exit 1 ;;
esac
/usr/sbin/nginx -t
/usr/bin/systemctl reload nginx
