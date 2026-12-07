#!/usr/bin/env bash
# Operator-only local ceremony. Never run through a recorded agent terminal.
set -Eeuo pipefail
umask 077

usage() {
  printf 'Usage: bash %s --ack-deferred-backup\n' "$0"
  printf 'Creates an encrypted ML-DSA-87 VPN root in ~/.local/share/astian/pki/vpn-root-2026.\n'
  printf 'Requires an interactive local terminal; OpenSSL prompts for the password.\n'
}
if [[ "${1:-}" == --help ]]; then usage; exit 0; fi
[[ $# == 1 && "$1" == --ack-deferred-backup ]] || { usage >&2; exit 1; }
[[ -t 0 && -t 1 && -r /dev/tty && -w /dev/tty ]] || {
  printf 'ERROR: run from your own interactive terminal, never through chat/CI/agent logs.\n' >&2
  exit 1
}
command -v openssl >/dev/null
openssl list -public-key-algorithms | grep -F ML-DSA-87 >/dev/null || {
  printf 'ERROR: this OpenSSL runtime lacks ML-DSA-87.\n' >&2
  exit 1
}
root_dir="${HOME}/.local/share/astian/pki/vpn-root-2026"
[[ ! -e "${root_dir}" && ! -L "${root_dir}" ]] || {
  printf 'ERROR: destination already exists; inspect it manually, do not overwrite keys.\n' >&2
  exit 1
}
printf '%s\n' \
  'This is a NEW definitive VPN root, not a disposable lab identity.' \
  'Subject: O=Astian, CN=Astian VPN PQ Root 2026' \
  'Validity: 5 years; CA path length: 1 (one intermediate level).' \
  'The key stays encrypted locally. No password file is created.' \
  'No trust is installed and no service is activated.' \
  'Backup is deferred by operator choice: losing this key/password loses issuance capability.' \
  'This workstation is currently online: this is NOT an offline key-generation ceremony.' \
  'Type GENERATE to continue:'
IFS= read -r confirmation </dev/tty
[[ "${confirmation}" == GENERATE ]] || { printf 'Cancelled.\n'; exit 1; }
mkdir -p -m 0700 "$(dirname -- "${root_dir}")"
mkdir -m 0700 "${root_dir}"
trap 'printf "Generation interrupted. Preserve and inspect %s; do not overwrite or regenerate blindly.\n" "${root_dir}" >&2' ERR
printf 'OpenSSL will ask for a strong unique password twice, then again for certificate creation.\n'
# No passphrase flags, environment variables, files or captured stdout.
# OpenSSL reads passwords directly from the operator's terminal.
openssl genpkey -algorithm ML-DSA-87 -aes-256-cbc -out "${root_dir}/root.key" </dev/tty
openssl req -new -x509 -key "${root_dir}/root.key" -days 1825 \
  -subj '/O=Astian/CN=Astian VPN PQ Root 2026' \
  -addext 'basicConstraints=critical,CA:TRUE,pathlen:1' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign' \
  -addext 'subjectKeyIdentifier=hash' \
  -out "${root_dir}/root.crt" </dev/tty
grep -q '^-----BEGIN ENCRYPTED PRIVATE KEY-----$' "${root_dir}/root.key"
openssl verify -check_ss_sig -CAfile "${root_dir}/root.crt" "${root_dir}/root.crt"
openssl x509 -in "${root_dir}/root.crt" -noout -subject -dates -fingerprint -sha256 \
  > "${root_dir}/public-info.txt"
chmod 0600 "${root_dir}/root.key" "${root_dir}/root.crt" "${root_dir}/public-info.txt"
printf 'Created encrypted root locally: %s\n' "${root_dir}"
printf 'Share only root.crt/public-info.txt. Never share root.key or the password.\n'
printf 'If any command failed, preserve and inspect the partial directory; do not regenerate blindly.\n'
