#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

# Called only by the private, annotated-tag publication workflow. No host
# deployment, PKI key material, source token or production environment is used.
ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT_DIR}"
die() { printf 'error: %s\n' "$*" >&2; exit 1; }
[[ "${GITHUB_REPOSITORY:-}" == goastian/midori-vpn-core-dev ]] || die "private Core workflow required"
[[ "${GITHUB_REF:-}" == refs/tags/v* ]] || die "tag workflow required"
version="${GITHUB_REF#refs/tags/v}"
product_version="$(cat VERSION)"
[[ "${product_version}" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || die "invalid product version"
[[ "${version}" == "${product_version}" || "${version}" == "${product_version}"-* ]] || die "unexpected product version"
[[ "${version}" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || die "invalid release version"
[[ "${GITHUB_SHA:-}" =~ ^[0-9a-f]{40}$ ]] || die "source revision required"
[[ "${SOURCE_DATE_EPOCH:-}" =~ ^[0-9]+$ ]] || die "source timestamp required"
[[ -n "${GITHUB_OUTPUT:-}" && -n "${RUNNER_TEMP:-}" ]] || die "workflow output and temporary directory required"
for command_name in docker gh cosign jq date; do
  command -v "${command_name}" >/dev/null || die "${command_name} required"
done
manifest=dist-release/workspace-manifest.json
jq -e --arg version "${version}" --arg product "${product_version}" --arg commit "${GITHUB_SHA}" --argjson epoch "${SOURCE_DATE_EPOCH}" '
  .schema_version == 3 and .product_version == $product and
  .release_version == $version and .git_tag == ("v" + $version) and
  .source_date_epoch == $epoch and
  ([.repositories[] | select(.component == "core") | .commit] == [$commit])
' "${manifest}" >/dev/null || die "source manifest differs from the approved tag"
[[ "$(git rev-parse HEAD)" == "${GITHUB_SHA}" ]] || die "checkout revision differs from workflow"
readonly image=ghcr.io/goastian/midori-vpn-management-pq
readonly package_api=/orgs/goastian/packages/container/midori-vpn-management-pq
tag_ref="${image}:${version}"
identity="https://github.com/goastian/midori-vpn-core-dev/.github/workflows/publish.yml@${GITHUB_REF}"
started="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
error_file="$(mktemp "${RUNNER_TEMP}/sidecar-package-check.XXXXXX")"
if tags="$(gh api --paginate "${package_api}/versions?per_page=100" --jq '.[].metadata.container.tags[]?' 2>"${error_file}")"; then
  :
elif grep -Fq 'HTTP 404' "${error_file}"; then
  tags=""
else
  die "could not establish existing sidecar versions"
fi
if grep -Fxq "${version}" <<< "${tags}"; then
  die "immutable sidecar version already exists"
fi
build_args=(
  --platform linux/amd64 --no-cache --provenance=false --sbom=false
  --file deploy/pki/Containerfile.sidecar --tag "${tag_ref}"
  --build-arg "SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH}"
  --label "org.opencontainers.image.version=${version}"
  --label "org.opencontainers.image.revision=${GITHUB_SHA}"
  --label "org.opencontainers.image.source=https://github.com/goastian/midori-vpn-core-dev"
)
digests=()
for attempt in first second; do
  docker buildx build "${build_args[@]}" \
    --metadata-file "${RUNNER_TEMP}/sidecar-${attempt}.metadata.json" \
    --output "type=oci,dest=${RUNNER_TEMP}/sidecar-${attempt}.oci.tar,rewrite-timestamp=true" deploy/pki
  digests+=("$(jq -er '."containerimage.digest" | select(test("^sha256:[0-9a-f]{64}$"))' \
    "${RUNNER_TEMP}/sidecar-${attempt}.metadata.json")")
done
[[ "${digests[0]}" == "${digests[1]}" ]] || die "clean sidecar builds are not reproducible"
# The version is never pushed if the independently built archive fails scanning.
CONTAINER_ENGINE=docker bash scripts/scan-oci.sh archive "${RUNNER_TEMP}/sidecar-first.oci.tar" \
  "dist-release/sidecar-${version}.archive.trivy.json"
docker buildx build "${build_args[@]}" \
  --metadata-file "${RUNNER_TEMP}/sidecar-push.metadata.json" \
  --output type=registry,rewrite-timestamp=true deploy/pki
digest="$(jq -er '."containerimage.digest" | select(test("^sha256:[0-9a-f]{64}$"))' \
  "${RUNNER_TEMP}/sidecar-push.metadata.json")"
[[ "${digest}" == "${digests[0]}" ]] || die "published sidecar differs from clean builds"
[[ "$(gh api "${package_api}" --jq .visibility)" == private ]] || die "sidecar package is not private"
verification_ref="${image}@${digest}"
CONTAINER_ENGINE=docker bash scripts/scan-oci.sh image "${verification_ref}" \
  "dist-release/sidecar-${version}.trivy.json"
docker run --rm -e SYFT_CACHE_DIR=/tmp/syft-cache -e DOCKER_CONFIG=/auth \
  -v "${HOME}/.docker/config.json:/auth/config.json:ro" -v "${PWD}/dist-release:/artifacts" \
  ghcr.io/anchore/syft@sha256:03215d0e98b661d0ecbc8575dbc14d65be1743b5de5df6410aecb7e80f95b060 \
  scan "registry:${verification_ref}" -o "spdx-json=/artifacts/sidecar-${version}.spdx.json"
jq -n --arg repository "${GITHUB_REPOSITORY}" --arg ref "${GITHUB_REF}" --arg commit "${GITHUB_SHA}" \
  --arg version "${version}" --arg product "${product_version}" --arg started "${started}" --arg finished "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  --arg run "${GITHUB_RUN_ID:?}" --arg attempt "${GITHUB_RUN_ATTEMPT:?}" \
  '{buildDefinition:{buildType:"https://slsa-framework.github.io/github-actions-buildtypes/workflow/v1",externalParameters:{workflow:{repository:("https://github.com/"+$repository),ref:$ref,path:".github/workflows/publish.yml"},product_version:$product,release_version:$version,component:"management-sidecar"},internalParameters:{github:{event_name:"push",runner_environment:"github-hosted"}},resolvedDependencies:[{uri:("git+https://github.com/"+$repository+"@"+$ref),digest:{gitCommit:$commit}}]},runDetails:{builder:{id:"https://github.com/actions/runner/github-hosted"},metadata:{invocationId:("https://github.com/"+$repository+"/actions/runs/"+$run+"/attempts/"+$attempt),startedOn:$started,finishedOn:$finished},byproducts:[]}}' \
  > "dist-release/sidecar-${version}.provenance.json"
cosign sign --yes "${verification_ref}"
cosign attest --yes --type slsaprovenance1 --predicate "dist-release/sidecar-${version}.provenance.json" "${verification_ref}"
cosign attest --yes --type spdxjson --predicate "dist-release/sidecar-${version}.spdx.json" "${verification_ref}"
docker pull "${tag_ref}" >/dev/null
docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "${tag_ref}" | grep -Fx "${verification_ref}"
[[ "$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "${tag_ref}")" == "${GITHUB_SHA}" ]] || die "sidecar revision label differs"
[[ "$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.version"}}' "${tag_ref}")" == "${version}" ]] || die "sidecar version label differs"
[[ "$(docker image inspect --format '{{index .Config.Labels "org.goastian.midorivpn.management-sidecar"}}' "${tag_ref}")" == 1 ]] || die "sidecar capability label missing"
cosign verify --certificate-identity "${identity}" --certificate-oidc-issuer https://token.actions.githubusercontent.com "${verification_ref}"
for type in slsaprovenance1 spdxjson; do
  cosign verify-attestation --type "${type}" --certificate-identity "${identity}" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com "${verification_ref}" \
    > "dist-release/sidecar-${version}.${type}.verify.json"
done
jq -e --arg commit "${GITHUB_SHA}" --arg ref "${GITHUB_REF}" --arg version "${version}" '
  def records: if type == "array" then .[] else . end;
  any(records; ((.payload | @base64d | fromjson).predicate) as $p |
    $p.buildDefinition.externalParameters.workflow.ref == $ref and
    $p.buildDefinition.externalParameters.release_version == $version and
    $p.buildDefinition.externalParameters.component == "management-sidecar" and
    $p.buildDefinition.resolvedDependencies[0].digest.gitCommit == $commit)
' "dist-release/sidecar-${version}.slsaprovenance1.verify.json" >/dev/null || die "sidecar provenance payload differs"
jq -e '
  def records: if type == "array" then .[] else . end;
  any(records; (.payload | @base64d | fromjson).predicate.spdxVersion == "SPDX-2.3")
' "dist-release/sidecar-${version}.spdxjson.verify.json" >/dev/null || die "sidecar SPDX attestation is invalid"
printf 'digest=%s\n' "${digest}" >> "${GITHUB_OUTPUT}"
