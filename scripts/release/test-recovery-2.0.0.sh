#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=scripts/release/recovery-2.0.0-policy.sh
source "${ROOT_DIR}/scripts/release/recovery-2.0.0-policy.sh"
tmp="$(mktemp -d "${TMPDIR:-/tmp}/midorivpn-recovery-test.XXXXXX")"
cleanup() { rm -rf -- "${tmp}"; }
trap cleanup EXIT
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
manifest="${ROOT_DIR}/scripts/release/testdata/recovery-2.0.0-manifest.json"
operations="$(git -C "${ROOT_DIR}" rev-parse HEAD)"
core_digest=sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
bash "${ROOT_DIR}/scripts/release/create-deployment-bundle.sh" --manifest "${manifest}" \
  --core-digest "${core_digest}" --control-digest "${RECOVERY_200_CONTROL}" \
  --sidecar-digest "${RECOVERY_200_SIDECAR}" --recovery-commit "${operations}" \
  --output-dir "${tmp}/midorivpn-2.0.0" >/dev/null
release="${tmp}/midorivpn-2.0.0/release.json"
recovery_200_validate "${release}" "${manifest}" || fail "exact approved metadata rejected"
for expression in \
  '.images.sidecar.digest = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"' \
  '.recovery.workflow_ref = "refs/heads/dev"' \
  '.recovery.source_commit = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"' \
  '.recovery.manifest_sha256 = "unapproved"' \
  '.images.control.digest = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"'; do
  jq "${expression}" "${release}" > "${tmp}/tampered.json"
  if recovery_200_validate "${tmp}/tampered.json" "${manifest}"; then
    fail "modified recovery authorization accepted: ${expression}"
  fi
done
cp "${manifest}" "${tmp}/modified-manifest.json"
printf '\n' >> "${tmp}/modified-manifest.json"
if recovery_200_validate "${release}" "${tmp}/modified-manifest.json"; then
  fail "nonidentical original manifest accepted"
fi
mkdir "${tmp}/bin"
cat > "${tmp}/bin/docker" <<'EOF'
#!/usr/bin/env bash
set -Eeuo pipefail
[[ "${1:-}" == pull ]] && exit 0
[[ "${1:-}" == image && "${2:-}" == inspect && "${3:-}" == --format ]]
case "${4:-}" in
  *RepoDigests*)
    if [[ "${5:-}" == ghcr.io/goastian/midori-vpn-core:* ]]; then
      printf '%s\n' "ghcr.io/goastian/midori-vpn-core@${TEST_CORE_DIGEST}"
    else
      printf '%s\n' "ghcr.io/goastian/midori-vpn-management-pq@${TEST_SIDECAR}"
    fi
    ;;
  *revision*) printf '%s\n' "${TEST_SOURCE}" ;;
  *version*) printf '2.0.0\n' ;;
  *management-sidecar*) printf '1\n' ;;
  *) exit 2 ;;
esac
EOF
cat > "${tmp}/bin/cosign" <<'EOF'
#!/usr/bin/env bash
set -Eeuo pipefail
[[ "$*" == *"${TEST_IDENTITY}"* ]]
[[ "$*" == *"--certificate-github-workflow-sha ${TEST_OPERATIONS}"* ]]
[[ "$*" == *"--certificate-oidc-issuer https://token.actions.githubusercontent.com"* ]]
[[ "${TEST_SIGNATURE_FAILURE:-false}" == false ]] || exit 1
if [[ "${1:-}" == verify ]]; then printf '{}\n'; exit 0; fi
[[ "${1:-}" == verify-attestation ]]
if [[ "$*" == *"--type slsaprovenance1"* ]]; then
  jq -cn --arg source "${TEST_ATTESTED_SOURCE:-${TEST_SOURCE}}" --arg operations "${TEST_OPERATIONS}" \
    --arg ref "${TEST_REF}" --arg manifest "${TEST_MANIFEST}" --arg component "${TEST_COMPONENT:-sidecar}" '
    {predicate:{buildDefinition:{externalParameters:{workflow:{ref:$ref},release_version:"2.0.0",component:$component,
      release_source_ref:"refs/tags/v2.0.0",source_manifest_sha256:$manifest},
      resolvedDependencies:[{digest:{gitCommit:$source}},{digest:{gitCommit:$operations}}]}}}' |
    base64 -w0 | jq -Rs '{payload:.}'
elif [[ "$*" == *"--type spdxjson"* ]]; then
  printf '{"predicate":{"spdxVersion":"SPDX-2.3"}}' | base64 -w0 | jq -Rs '{payload:.}'
else
  exit 2
fi
EOF
chmod 0700 "${tmp}/bin/docker" "${tmp}/bin/cosign"
export TEST_SIDECAR="${RECOVERY_200_SIDECAR}" TEST_SOURCE="${RECOVERY_200_SOURCE}"
export TEST_CORE_DIGEST="${core_digest}"
export TEST_IDENTITY="${RECOVERY_200_IDENTITY}" TEST_OPERATIONS="${operations}"
export TEST_REF="${RECOVERY_200_REF}" TEST_MANIFEST="${RECOVERY_200_MANIFEST}"
verify() {
  PATH="${tmp}/bin:${PATH}" CONTAINER_ENGINE=docker bash \
    "${tmp}/midorivpn-2.0.0/scripts/release/verify-oci-release.sh" "${2:-sidecar}" "$1" "${manifest}"
}
verify "${release}" >/dev/null || fail "approved frozen image and recovery signatures rejected"
TEST_COMPONENT=core verify "${release}" core >/dev/null || fail "approved frozen Core recovery rejected"
if TEST_SIGNATURE_FAILURE=true verify "${release}" >/dev/null 2>&1; then
  fail "unverifiable signature accepted"
fi
if TEST_ATTESTED_SOURCE=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb verify "${release}" >/dev/null 2>&1; then
  fail "valid signature with substituted provenance source accepted"
fi
jq '.images.sidecar.workflow_identity = "https://github.com/goastian/midori-vpn-core-dev/.github/workflows/recover-2.0.0.yml@refs/heads/dev"' \
  "${release}" > "${tmp}/mutable-identity.json"
if verify "${tmp}/mutable-identity.json" >/dev/null 2>&1; then
  fail "mutable branch signing identity accepted"
fi
jq '.recovery.workflow_commit = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"' "${release}" > "${tmp}/wrong-operations.json"
if verify "${tmp}/wrong-operations.json" >/dev/null 2>&1; then
  fail "substituted operational workflow SHA accepted"
fi
if GITHUB_REPOSITORY=goastian/midori-vpn-core GITHUB_REF="${RECOVERY_200_REF}" \
  bash "${ROOT_DIR}/scripts/release/recover-oci-2.0.0.sh" > "${tmp}/public.log" 2>&1; then
  fail "public repository accepted for private recovery"
fi
grep -Fq 'private recovery repository required' "${tmp}/public.log" || fail "repository failure not explicit"
if GITHUB_REPOSITORY=goastian/midori-vpn-core-dev GITHUB_REF=refs/heads/dev \
  bash "${ROOT_DIR}/scripts/release/recover-oci-2.0.0.sh" > "${tmp}/branch.log" 2>&1; then
  fail "mutable branch could invoke recovery publication"
fi
grep -Fq 'immutable recovery ref required' "${tmp}/branch.log" || fail "recovery ref failure not explicit"
printf 'Immutable 2.0.0 recovery authorization and verifier tests passed.\n'
