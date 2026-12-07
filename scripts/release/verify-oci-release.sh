#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
component="${1:-}"
release_json="${2:-}"
workspace_manifest="${3:-}"
container_engine="${CONTAINER_ENGINE:-docker}"
# shellcheck source=deploy/host/lib/common.sh
source "${ROOT_DIR}/deploy/host/lib/common.sh"

case "${component}" in
  core)
    expected_image_name="ghcr.io/goastian/midori-vpn-core"
    expected_repository="goastian/midori-vpn-core-dev"
    ;;
  control)
    expected_image_name="ghcr.io/goastian/midori-vpn-control"
    expected_repository="goastian/midori-vpn-control-dev"
    ;;
  sidecar)
    expected_image_name="ghcr.io/goastian/midori-vpn-management-pq"
    expected_repository="goastian/midori-vpn-core-dev"
    ;;
  *)
    printf 'usage: %s {core|control|sidecar} RELEASE_JSON WORKSPACE_MANIFEST\n' "$0" >&2
    exit 2
    ;;
esac

host_require_regular_file "${release_json}"
host_require_regular_file "${workspace_manifest}"
case "${container_engine}" in
  docker|podman) ;;
  *) host_die "CONTAINER_ENGINE must be docker or podman" ;;
esac
for command_name in "${container_engine}" cosign jq; do
  host_require_command "${command_name}"
done

pull_ref="$(jq -er --arg component "${component}" '.images[$component].pull_ref' "${release_json}")"
digest="$(jq -er --arg component "${component}" '.images[$component].digest' "${release_json}")"
verification_ref="$(jq -er --arg component "${component}" '.images[$component].verification_ref' "${release_json}")"
repository="$(jq -er --arg component "${component}" '.images[$component].source_repository' "${release_json}")"
identity="$(jq -er --arg component "${component}" '.images[$component].workflow_identity' "${release_json}")"
release_version="$(jq -er .release_version "${release_json}")"
git_tag="$(jq -er .git_tag "${release_json}")"
manifest_component="${component}"
[[ "${component}" != sidecar ]] || manifest_component=core
expected_commit="$(jq -er --arg component "${manifest_component}" '.repositories[] | select(.component == $component) | .commit' "${workspace_manifest}")"

host_validate_versioned_image "${pull_ref}" "${component} image"
[[ "${pull_ref}" == "${expected_image_name}:${release_version}" ]] || host_die "${component} pull tag is inconsistent"
[[ "${digest}" =~ ^sha256:[0-9a-f]{64}$ ]] || host_die "${component} expected digest is invalid"
[[ "${verification_ref}" == "${expected_image_name}@${digest}" ]] || host_die "${component} verification reference is inconsistent"
[[ "${repository}" == "${expected_repository}" ]] || host_die "${component} source repository is inconsistent"
workflow_commit="${expected_commit}"
workflow_ref="refs/tags/${git_tag}"
recovery=false
if [[ "${identity}" != "https://github.com/${expected_repository}/.github/workflows/publish.yml@refs/tags/${git_tag}" ]]; then
  [[ "${component}" == core || "${component}" == sidecar ]] || host_die "${component} recovery signing is forbidden"
  # shellcheck source=scripts/release/recovery-2.0.0-policy.sh
  source "${ROOT_DIR}/scripts/release/recovery-2.0.0-policy.sh"
  [[ "${identity}" == "${RECOVERY_200_IDENTITY}" ]] || host_die "unapproved recovery workflow identity"
  recovery_200_validate "${release_json}" "${workspace_manifest}" || host_die "recovery metadata or original source manifest differs"
  [[ "${expected_commit}" == "${RECOVERY_200_SOURCE}" ]] || host_die "recovery application source differs"
  workflow_commit="$(jq -er .recovery.workflow_commit "${release_json}")"
  workflow_ref="${RECOVERY_200_REF}"
  recovery=true
fi

"${container_engine}" pull --quiet "${pull_ref}" >/dev/null
if ! "${container_engine}" image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "${pull_ref}" |
  grep -Fxq "${verification_ref}"; then
  host_die "${component} tag does not resolve to the approved digest"
fi
actual_commit="$("${container_engine}" image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "${pull_ref}")"
actual_version="$("${container_engine}" image inspect --format '{{index .Config.Labels "org.opencontainers.image.version"}}' "${pull_ref}")"
[[ "${actual_commit}" == "${expected_commit}" ]] || host_die "${component} image revision label is invalid"
[[ "${actual_version}" == "${release_version}" ]] || host_die "${component} image version label is invalid"
if [[ "${component}" == sidecar ]]; then
  [[ "$("${container_engine}" image inspect --format '{{index .Config.Labels "org.goastian.midorivpn.management-sidecar"}}' "${pull_ref}")" == 1 ]] ||
    host_die "sidecar capability label missing"
fi

cosign verify \
  --certificate-identity "${identity}" \
  --certificate-github-workflow-sha "${workflow_commit}" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  "${verification_ref}"

verification_dir="$(mktemp -d "${TMPDIR:-/tmp}/midorivpn-verify.XXXXXX")"
cleanup() { rm -rf -- "${verification_dir}"; }
trap cleanup EXIT
cosign verify-attestation \
  --type slsaprovenance1 \
  --certificate-identity "${identity}" \
  --certificate-github-workflow-sha "${workflow_commit}" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  "${verification_ref}" > "${verification_dir}/provenance.json"

cosign verify-attestation \
  --type spdxjson \
  --certificate-identity "${identity}" \
  --certificate-github-workflow-sha "${workflow_commit}" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  "${verification_ref}" > "${verification_dir}/spdx.json"

if [[ "${recovery}" == true ]]; then
  jq -e --arg commit "${expected_commit}" --arg operations "${workflow_commit}" \
    --arg ref "${workflow_ref}" --arg component "${component}" --arg manifest "${RECOVERY_200_MANIFEST}" '
    def records: if type == "array" then .[] else . end;
    any(records; ((.payload | @base64d | fromjson).predicate) as $p |
      $p.buildDefinition.externalParameters.workflow.ref == $ref and
      $p.buildDefinition.externalParameters.release_version == "2.0.0" and
      $p.buildDefinition.externalParameters.component == $component and
      $p.buildDefinition.externalParameters.release_source_ref == "refs/tags/v2.0.0" and
      $p.buildDefinition.externalParameters.source_manifest_sha256 == $manifest and
      $p.buildDefinition.resolvedDependencies[0].digest.gitCommit == $commit and
      $p.buildDefinition.resolvedDependencies[1].digest.gitCommit == $operations)
  ' "${verification_dir}/provenance.json" >/dev/null || host_die "recovery attestation does not bind frozen application and operational sources"
  jq -e '
    def records: if type == "array" then .[] else . end;
    any(records; (.payload | @base64d | fromjson).predicate.spdxVersion == "SPDX-2.3")
  ' "${verification_dir}/spdx.json" >/dev/null || host_die "recovery SPDX attestation is invalid"
fi

printf 'Verified %s tag %s at %s\n' "${component}" "${pull_ref}" "${digest}"
