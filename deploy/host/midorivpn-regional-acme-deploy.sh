#!/usr/bin/env bash
# Configured only on the Astian VPN certificate lineage.
set -Eeuo pipefail
[[ "${RENEWED_LINEAGE:-}" == /etc/letsencrypt/live/midorivpn-regional ]] || {
  printf 'Unexpected regional renewal lineage; refusing nginx reload.\n' >&2
  exit 1
}
/usr/sbin/nginx -t
/usr/bin/systemctl reload nginx
