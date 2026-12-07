#!/usr/bin/env bash
# Operator's local terminal only. Passwords are entered directly into OpenSSL.
set -Eeuo pipefail
umask 077
directory="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
base="${HOME}/.local/share/astian/pki/vpn-local-management-2026"
exec python3 -B "${directory}/local-management.py" issue \
  --csr-dir "${base}/csr" \
  --roots-dir "${base}/roots" \
  --output-dir "${base}/issued-$(date -u +%Y%m%d)"
