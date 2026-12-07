#!/usr/bin/env bash
# Local operator signs host-generated public CSRs; no CA secret leaves this PC.
set -Eeuo pipefail
umask 077

usage() {
  printf 'Usage: bash %s CSR_DIRECTORY NEW_OUTPUT_DIRECTORY\n' "$0"
  printf 'Interactive local signing of four 30-day ML-DSA-87 management identities.\n'
}
if [[ "${1:-}" == --help ]]; then usage; exit 0; fi
[[ $# == 2 ]] || { usage >&2; exit 1; }
[[ -t 0 && -t 1 ]] || {
  printf 'ERROR: use your local interactive terminal; never send the root password to the agent.\n' >&2
  exit 1
}
csr_dir="$1"
output="$2"
root="${HOME}/.local/share/astian/pki/vpn-root-2026"
expected=8C5B8B04F99AA3708EB1E69E07E8DD1E7F2FDB74C3601765011D30E024EE9D1A
[[ "${csr_dir}" == /* && -d "${csr_dir}" && ! -L "${csr_dir}" &&
   "${output}" == /* && ! -e "${output}" && ! -L "${output}" ]] || {
  printf 'ERROR: use a real absolute CSR directory and a new absolute output directory.\n' >&2
  exit 1
}
for name in root.crt root.key; do
  [[ -f "${root}/${name}" && ! -L "${root}/${name}" ]] || exit 1
done
[[ ! -L "${root}" && "$(stat -c %a "${root}")" == 700 &&
   "$(stat -c %a "${root}/root.key")" == 600 ]] || exit 1
grep -q '^-----BEGIN ENCRYPTED PRIVATE KEY-----$' "${root}/root.key"
actual="$(openssl x509 -in "${root}/root.crt" -noout -fingerprint -sha256)"
actual="${actual#*=}"
[[ "${actual//:/}" == "${expected}" ]] || {
  printf 'ERROR: root fingerprint differs from the approved certificate.\n' >&2
  exit 1
}
openssl verify -check_ss_sig -CAfile "${root}/root.crt" "${root}/root.crt"
openssl x509 -in "${root}/root.crt" -noout -checkend 2592000
identities=(principal-server principal-client regional-server regional-client)
for identity in "${identities[@]}"; do
  csr="${csr_dir}/${identity}.csr"
  [[ -f "${csr}" && ! -L "${csr}" && "$(stat -c %s "${csr}")" -le 65536 ]] || exit 1
  openssl req -in "${csr}" -verify -noout
  openssl req -in "${csr}" -noout -text | grep -F 'Public Key Algorithm: ML-DSA-87' >/dev/null
done
printf '%s\n' \
  'Sign four management identities under the approved VPN root, valid for 30 days.' \
  'Only public CSRs/certificates are handled here; host keys remain on each server.' \
  'CSR-requested names/extensions are ignored; fixed IP, URI and purpose profiles are used.' \
  'OpenSSL will request the existing root password once for each identity.' \
  'Type SIGN to continue:'
IFS= read -r confirmation </dev/tty
[[ "${confirmation}" == SIGN ]] || exit 1
mkdir -m 0700 "${output}"
trap 'printf "Signing interrupted. Preserve %s and inspect partial certificates; do not overwrite.\n" "${output}" >&2' ERR
cp "${root}/root.crt" "${output}/root.crt"
for identity in "${identities[@]}"; do
  role="${identity%-*}"
  purpose="${identity##*-}"
  address=10.254.240.1
  [[ "${role}" != regional ]] || address=10.254.240.2
  eku=clientAuth
  [[ "${purpose}" != server ]] || eku=serverAuth
  {
    printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n'
    printf 'extendedKeyUsage=%s\n' "${eku}"
    printf 'subjectAltName=IP:%s,URI:spiffe://vpn.astian.org/management/%s/%s\n' "${address}" "${role}" "${purpose}"
  } > "${output}/${identity}.ext"
  serial="$(openssl rand -hex 19)"
  openssl x509 -req -in "${csr_dir}/${identity}.csr" \
    -subj "/O=Astian/CN=MidoriVPN ${identity}" \
    -CA "${root}/root.crt" -CAkey "${root}/root.key" -set_serial "0x${serial}" \
    -days 30 -copy_extensions none -extfile "${output}/${identity}.ext" \
    -out "${output}/${identity}.crt" </dev/tty
  openssl verify -purpose "ssl${purpose}" -CAfile "${output}/root.crt" "${output}/${identity}.crt"
  if [[ "${purpose}" == server ]]; then
    openssl verify -verify_ip "${address}" -CAfile "${output}/root.crt" "${output}/${identity}.crt"
  fi
done
(
  cd "${output}"
  sha256sum root.crt principal-server.crt principal-client.crt regional-server.crt regional-client.crt > SHA256SUMS
)
printf 'Public certificates created: %s\nNo trust installed; no service activated.\n' "${output}"
