#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT_DIR}"
# shellcheck source=scripts/release/recovery-2.0.0-policy.sh
source scripts/release/recovery-2.0.0-policy.sh
die() { printf 'error: %s\n' "$*" >&2; exit 1; }
[[ "${GITHUB_REPOSITORY:-}" == goastian/midori-vpn-core-dev ]] || die "private recovery repository required"
[[ "${GITHUB_REF:-}" == "${RECOVERY_200_REF}" ]] || die "immutable recovery ref required"
[[ "${RECOVERY_CONFIRMATION:-}" == RECOVER_2.0.0_EXACT_SOURCE_AND_DIGEST ]] || die "explicit recovery confirmation required"
[[ "${GITHUB_SHA:-}" =~ ^[0-9a-f]{40}$ ]] || die "operational workflow commit required"
[[ "$(git rev-parse HEAD)" == "${GITHUB_SHA}" ]] || die "operational checkout differs"
[[ "$(git cat-file -t "${RECOVERY_200_REF}")" == tag ]] || die "annotated operational tag required"
[[ "$(git rev-parse "${RECOVERY_200_REF}^{}")" == "${GITHUB_SHA}" ]] || die "operational tag differs"
source_dir="${ROOT_DIR}/application"
manifest="${ROOT_DIR}/dist-release/workspace-manifest.json"
actual="$(sha256sum "${manifest}")"
[[ "${actual%% *}" == "${RECOVERY_200_MANIFEST}" ]] || die "original coordinated source manifest changed"
[[ "$(git -C "${source_dir}" rev-parse HEAD)" == "${RECOVERY_200_SOURCE}" ]] || die "frozen application checkout differs"
[[ "$(git -C "${source_dir}" cat-file -t refs/tags/v2.0.0)" == tag ]] || die "annotated application release tag required"
[[ "$(git -C "${source_dir}" rev-parse 'v2.0.0^{}')" == "${RECOVERY_200_SOURCE}" ]] || die "application release tag changed"
[[ -z "$(git -C "${source_dir}" status --porcelain)" ]] || die "application checkout is dirty"
git diff --quiet "${RECOVERY_200_SOURCE}" HEAD -- internal/ cmd/vpn-core/ Dockerfile go.mod go.sum deploy/postgres/ ||
  die "recovery must not change frozen application code or database schema"
epoch="$(jq -er .source_date_epoch "${manifest}")"
[[ "${epoch}" =~ ^[0-9]+$ ]] || die "invalid original build epoch"
readonly sidecar_image=ghcr.io/goastian/midori-vpn-management-pq
readonly core_image=ghcr.io/goastian/midori-vpn-core
mkdir -p dist-release

# Verify the already successful Control publication using its original identity.
jq -n --arg digest "${RECOVERY_200_CONTROL}" '
  {release_version:"2.0.0",git_tag:"v2.0.0",images:{control:{
    pull_ref:"ghcr.io/goastian/midori-vpn-control:2.0.0",digest:$digest,
    verification_ref:("ghcr.io/goastian/midori-vpn-control@"+$digest),
    source_repository:"goastian/midori-vpn-control-dev",
    workflow_identity:"https://github.com/goastian/midori-vpn-control-dev/.github/workflows/publish.yml@refs/tags/v2.0.0"}}}
' > dist-release/control-preflight.json
CONTAINER_ENGINE=docker bash scripts/release/verify-oci-release.sh \
  control dist-release/control-preflight.json "${manifest}"
# Read credentials were used for Control above. Publication uses only this
# job's short-lived token; neither token is passed into a build or an artifact.
printf '%s' "${RECOVERY_REGISTRY_TOKEN:?}" | docker login ghcr.io --username "${GITHUB_ACTOR:?}" --password-stdin
unset RECOVERY_REGISTRY_TOKEN

build() {
  local component="$1" attempt="$2" exporter="$3" image file context
  case "${component}" in
    sidecar) image="${sidecar_image}"; file=deploy/pki/Containerfile.sidecar; context=deploy/pki ;;
    core) image="${core_image}"; file=Dockerfile; context=. ;;
    *) die "unsupported recovery component" ;;
  esac
  (
    cd "${source_dir}"
    docker buildx build --platform linux/amd64 --no-cache --provenance=false --sbom=false \
      --file "${file}" --tag "${image}:2.0.0" --build-arg "SOURCE_DATE_EPOCH=${epoch}" \
      --label org.opencontainers.image.version=2.0.0 \
      --label "org.opencontainers.image.revision=${RECOVERY_200_SOURCE}" \
      --label org.opencontainers.image.source=https://github.com/goastian/midori-vpn-core-dev \
      --metadata-file "${RUNNER_TEMP:?}/${component}-${attempt}.metadata.json" \
      --output "${exporter}" "${context}"
  )
}
digest_of() {
  jq -er '."containerimage.digest" | select(test("^sha256:[0-9a-f]{64}$"))' "${RUNNER_TEMP}/$1.metadata.json"
}
declare -A digests=()
for component in sidecar core; do
  image="${sidecar_image}"
  [[ "${component}" != core ]] || image="${core_image}"
  package="${image##*/}"
  # Both packages already exist: a REST lookup failure is never treated as
  # permission to create/replace a version.
  [[ "$(gh api "/orgs/goastian/packages/container/${package}" --jq .visibility)" == private ]] ||
    die "${component} package privacy could not be established"
  started="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  for attempt in first second; do
    build "${component}" "${attempt}" "type=oci,dest=${RUNNER_TEMP}/${component}-${attempt}.oci.tar,rewrite-timestamp=true"
  done
  first="$(digest_of "${component}-first")"
  [[ "${first}" == "$(digest_of "${component}-second")" ]] || die "${component} clean builds differ"
  if [[ "${component}" == sidecar ]]; then
    [[ "${first}" == "${RECOVERY_200_SIDECAR}" ]] || die "rebuilt sidecar differs from the approved existing digest"
  fi
  CONTAINER_ENGINE=docker bash scripts/scan-oci.sh archive "${RUNNER_TEMP}/${component}-first.oci.tar" \
    "dist-release/${component}-2.0.0.archive.trivy.json"
  tags="$(gh api --paginate "/orgs/goastian/packages/container/${package}/versions?per_page=100" --jq '.[].metadata.container.tags[]?')"
  if grep -Fxq 2.0.0 <<< "${tags}"; then
    docker pull "${image}:2.0.0" >/dev/null
    docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "${image}:2.0.0" |
      grep -Fx "${image}@${first}" || die "existing ${component} tag differs; replacement is forbidden"
    printf 'Reusing unchanged %s digest %s; no image push.\n' "${component}" "${first}"
  else
    [[ "${component}" == core ]] || die "approved existing sidecar tag disappeared"
    build core push type=registry,rewrite-timestamp=true
    [[ "$(digest_of core-push)" == "${first}" ]] || die "published Core differs from both clean builds"
  fi
  digests["${component}"]="${first}"
  [[ "$(gh api "/orgs/goastian/packages/container/${package}" --jq .visibility)" == private ]] ||
    die "${component} package privacy changed before signing"
  reference="${image}@${first}"
  CONTAINER_ENGINE=docker bash scripts/scan-oci.sh image "${reference}" "dist-release/${component}-2.0.0.trivy.json"
  docker run --rm -e SYFT_CACHE_DIR=/tmp/syft-cache -e DOCKER_CONFIG=/auth \
    -v "${HOME}/.docker/config.json:/auth/config.json:ro" -v "${ROOT_DIR}/dist-release:/artifacts" \
    ghcr.io/anchore/syft@sha256:03215d0e98b661d0ecbc8575dbc14d65be1743b5de5df6410aecb7e80f95b060 \
    scan "registry:${reference}" -o "spdx-json=/artifacts/${component}-2.0.0.spdx.json"
  jq -e '.spdxVersion == "SPDX-2.3" and (.packages | length > 0)' \
    "dist-release/${component}-2.0.0.spdx.json" >/dev/null || die "empty or invalid independent SPDX"
  jq -n --arg component "${component}" --arg source "${RECOVERY_200_SOURCE}" --arg operations "${GITHUB_SHA}" \
    --arg ref "${RECOVERY_200_REF}" --arg manifest "${RECOVERY_200_MANIFEST}" \
    --arg started "${started}" --arg finished "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    --arg invocation "https://github.com/${GITHUB_REPOSITORY}/actions/runs/${GITHUB_RUN_ID:?}/attempts/${GITHUB_RUN_ATTEMPT:?}" \
    '{buildDefinition:{buildType:"https://slsa-framework.github.io/github-actions-buildtypes/workflow/v1",
      externalParameters:{workflow:{repository:"https://github.com/goastian/midori-vpn-core-dev",ref:$ref,path:".github/workflows/recover-2.0.0.yml"},
        product_version:"2.0.0",release_version:"2.0.0",component:$component,release_source_ref:"refs/tags/v2.0.0",source_manifest_sha256:$manifest},
      internalParameters:{github:{event_name:"workflow_dispatch",runner_environment:"github-hosted"}},
      resolvedDependencies:[
        {uri:"git+https://github.com/goastian/midori-vpn-core-dev@refs/tags/v2.0.0",digest:{gitCommit:$source}},
        {uri:("git+https://github.com/goastian/midori-vpn-core-dev@"+$ref),digest:{gitCommit:$operations}}]},
      runDetails:{builder:{id:"https://github.com/actions/runner/github-hosted"},metadata:{invocationId:$invocation,startedOn:$started,finishedOn:$finished},byproducts:[]}}' \
    > "dist-release/${component}-2.0.0.provenance.json"
  cosign sign --yes "${reference}"
  cosign attest --yes --type slsaprovenance1 --predicate "dist-release/${component}-2.0.0.provenance.json" "${reference}"
  cosign attest --yes --type spdxjson --predicate "dist-release/${component}-2.0.0.spdx.json" "${reference}"
done
bash scripts/release/create-deployment-bundle.sh --manifest "${manifest}" \
  --core-digest "${digests[core]}" --control-digest "${RECOVERY_200_CONTROL}" \
  --sidecar-digest "${digests[sidecar]}" --recovery-commit "${GITHUB_SHA}" \
  --output-dir dist-release/midorivpn-2.0.0
for component in core sidecar; do
  CONTAINER_ENGINE=docker bash scripts/release/verify-oci-release.sh \
    "${component}" dist-release/midorivpn-2.0.0/release.json "${manifest}" \
    > "dist-release/${component}-2.0.0.recovery-verify.log"
  reference="${core_image}@${digests[core]}"
  [[ "${component}" != sidecar ]] || reference="${sidecar_image}@${digests[sidecar]}"
  for type in slsaprovenance1 spdxjson; do
    cosign verify-attestation --type "${type}" --certificate-identity "${RECOVERY_200_IDENTITY}" \
      --certificate-github-workflow-sha "${GITHUB_SHA}" \
      --certificate-oidc-issuer https://token.actions.githubusercontent.com "${reference}" \
      > "dist-release/${component}-2.0.0.${type}.verify.json"
  done
done
printf 'Recovered immutable 2.0.0 publication; source Git tags and existing OCI digests unchanged.\n'
