#!/usr/bin/env bash
# Operator's local terminal only. OpenSSL reads passwords from /dev/tty.
set -Eeuo pipefail
umask 077
directory="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
base="${HOME}/.local/share/astian/pki/vpn-observability-2026"
exec python3 -B "${directory}/observability.py" issue \
  --csr-dir "${base}/csr" \
  --root-dir "${base}/root" \
  --output-dir "${base}/issued-$(date -u +%Y%m%d)"
