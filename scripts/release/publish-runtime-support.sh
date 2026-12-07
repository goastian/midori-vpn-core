#!/usr/bin/env bash
# One approved operational source set. Never overwrite an existing OCI version.
set -Eeuo pipefail
umask 077
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
die() { printf 'error: %s\n' "$*" >&2; exit 1; }
component="${1:-}"
case "${component}" in
  postgres) version=19.0.0-astian.1; recipe=deploy/postgres/Containerfile ;;
  redis) version=8.10.4-astian.1; recipe=deploy/redis/Containerfile ;;
  pgbouncer) version=1.25.2-astian.1; recipe=deploy/pgbouncer/Containerfile ;;
  prometheus) version=3.16.0-astian.1; recipe=deploy/observability/Containerfile.prometheus ;;
  grafana) version=13.3.2-astian.1; recipe=deploy/observability/Containerfile.grafana ;;
  core)
    [[ "${GITHUB_REF:-}" == refs/tags/core-proxy-device-revocation-2.0.0-ops.4 ]] ||
      die "Core correction requires its own immutable ref"
    version=2.0.0-ops.4; recipe=Dockerfile ;;
  *) die "unsupported runtime component" ;;
esac
approved_ref=refs/tags/runtime-2.0.0-20261206
if [[ "${GITHUB_REF:-}" == refs/tags/runtime-observability-2.0.0-20261206 ]]; then
  [[ "${component}" == prometheus || "${component}" == grafana ]] || die "observability retry forbids other components"
  approved_ref=refs/tags/runtime-observability-2.0.0-20261206
fi
if [[ "${GITHUB_REF:-}" == refs/tags/runtime-pooler-2.0.0-20261206 ]]; then
  [[ "${component}" == pgbouncer ]] || die "pooler correction forbids other components"
  approved_ref=refs/tags/runtime-pooler-2.0.0-20261206
  version=1.25.2-astian.2
fi
if [[ "${GITHUB_REF:-}" == refs/tags/core-proxy-device-revocation-2.0.0-ops.4 ]]; then
  [[ "${component}" == core ]] || die "Core correction forbids other components"
  approved_ref=refs/tags/core-proxy-device-revocation-2.0.0-ops.4
fi
readonly approved_ref
[[ "${GITHUB_REPOSITORY:-}" == goastian/midori-vpn-core-dev ]] || die "private repository required"
[[ "${GITHUB_REF:-}" == "${approved_ref}" ]] || die "immutable operational tag required"
[[ "${GITHUB_SHA:-}" =~ ^[0-9a-f]{40}$ ]] || die "operational commit required"
[[ "$(git rev-parse HEAD)" == "${GITHUB_SHA}" ]] || die "checkout differs"
[[ -z "$(git status --porcelain)" ]] || die "dirty operational checkout"
[[ "$(git cat-file -t "${approved_ref}")" == tag ]] || die "annotated operational tag required"
[[ "$(git rev-parse "${approved_ref}^{}")" == "${GITHUB_SHA}" ]] || die "operational tag changed"
[[ "$(git rev-parse 'v2.0.0^{}')" == a372f8192702b5cdae27ed141b0574d139c37cf9 ]] || die "product source tag changed"
if [[ "${component}" == core ]]; then
  # Explicit operator-approved application correction, not a general release.
  # Never rebuild the frozen product tag with changed sources.
  baseline=b360dcad34c06642579bc51225017ba14c87332b
  [[ "$(git rev-parse 'core-proxy-expiry-2.0.0-ops.3^{}')" == "${baseline}" ]] ||
    die "previous Core correction tag changed"
  changed_files="$(git diff --name-only "${baseline}" HEAD -- internal/ cmd/ Dockerfile go.mod go.sum .dockerignore)"
  [[ -n "${changed_files}" ]] || die "no Core proxy device revocation correction found"
  while IFS= read -r changed; do
    case "${changed}" in
      cmd/vpn-core/main.go|internal/config/config.go|\
      internal/api/management.go|internal/api/management_test.go|internal/api/ratelimit.go|internal/api/router.go|internal/api/router_contract_test.go|\
      internal/control/proxy_access.go|internal/control/transport_credentials_integration_test.go|\
      internal/nodeplane/client.go|internal/repo/proxy_access.go|\
      internal/proxy/access_leases.go|internal/proxy/proxy.go|internal/proxy/forward.go|internal/proxy/proxy_test.go|internal/proxy/server_test.go) ;;
      *) die "Core correction contains an unapproved application change: ${changed}" ;;
    esac
  done <<< "${changed_files}"
else
  git diff --quiet v2.0.0 HEAD -- internal/ cmd/vpn-core/ Dockerfile go.mod go.sum ||
    die "runtime support may not change frozen Core"
fi
image="ghcr.io/goastian/midori-vpn-${component}"
tag="${image}:${version}"
identity="https://github.com/${GITHUB_REPOSITORY}/.github/workflows/publish-runtime-support.yml@${approved_ref}"
out="${ROOT}/dist-runtime/${component}"
mkdir -p "${out}"
package_api="/orgs/goastian/packages/container/midori-vpn-${component}"
# Establish that the separate package-read credential can inspect organization
# package metadata before treating any component-specific 404 as first creation.
[[ "$(gh api /orgs/goastian/packages/container/midori-vpn-core --jq .visibility)" == private ]] ||
  die "read-only package metadata authorization could not be established"
errors="${RUNNER_TEMP:?}/${component}-package.err"
package_exists=false
if privacy="$(gh api "${package_api}" --jq .visibility 2>"${errors}")"; then
  [[ "${privacy}" == private ]] || die "existing support package is not private"
  package_exists=true
elif ! grep -Fq 'HTTP 404' "${errors}"; then
  cat "${errors}" >&2
  die "package metadata lookup failed"
fi
tags=""
if [[ "${package_exists}" == true ]]; then
  tags="$(gh api --paginate "${package_api}/versions?per_page=100" --jq '.[].metadata.container.tags[]?')"
fi
epoch="$(git show -s --format=%ct "${GITHUB_SHA}")"
started="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
builder="${RUNTIME_SUPPORT_BUILDER:?job-owned builder required}"
[[ "${builder}" =~ ^builder-[0-9a-f-]{36}$ ]] || die "unexpected builder identity"
build() {
  local attempt="$1" output="$2"
  docker buildx build --builder "${builder}" --platform linux/amd64 --no-cache --provenance=false --sbom=false \
    --file "${recipe}" --tag "${tag}" --build-arg "SOURCE_DATE_EPOCH=${epoch}" \
    --label "org.opencontainers.image.version=${version}" \
    --label "org.opencontainers.image.revision=${GITHUB_SHA}" \
    --label "org.opencontainers.image.source=https://github.com/${GITHUB_REPOSITORY}" \
    --metadata-file "${RUNNER_TEMP}/${component}-${attempt}.json" --output "${output}" .
}
digest_of() {
  jq -er '."containerimage.digest"|select(test("^sha256:[0-9a-f]{64}$"))' "${RUNNER_TEMP}/${component}-$1.json"
}
for attempt in first second; do
  build "${attempt}" "type=oci,dest=${RUNNER_TEMP}/${component}-${attempt}.oci.tar,rewrite-timestamp=true"
  # Only this job's freshly created builder is pruned. Keep the OCI evidence;
  # do not accumulate two full Go/module/compiler trees on a hosted runner.
  docker buildx prune --builder "${builder}" --all --force
done
digest="$(digest_of first)"
[[ "${digest}" == "$(digest_of second)" ]] || die "independent clean builds differ"
rm -- "${RUNNER_TEMP}/${component}-second.oci.tar"
CONTAINER_ENGINE=docker bash scripts/scan-oci.sh archive "${RUNNER_TEMP}/${component}-first.oci.tar" "${out}/archive.trivy.json"
reference="${image}@${digest}"
if grep -Fxq "${version}" <<< "${tags}"; then
  docker pull "${tag}" >/dev/null
  docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "${tag}" |
    grep -Fx "${reference}" || die "immutable support image differs; replacement forbidden"
  printf 'Reusing identical existing digest; no image push.\n'
else
  build push type=registry,rewrite-timestamp=true
  [[ "$(digest_of push)" == "${digest}" ]] || die "pushed image differs from clean builds"
fi
# New organization packages can be briefly absent from REST after registry
# creation. Retry ONLY that known 404; never sign without positive privacy proof.
private=false
for _ in {1..12}; do
  if privacy="$(gh api "${package_api}" --jq .visibility 2>"${errors}")"; then
    [[ "${privacy}" == private ]] || die "published package is not private"
    private=true
    break
  fi
  grep -Fq 'HTTP 404' "${errors}" || { cat "${errors}" >&2; die "privacy verification failed"; }
  sleep 5
done
[[ "${private}" == true ]] || die "package privacy was never verified; do not deploy"
CONTAINER_ENGINE=docker bash scripts/scan-oci.sh image "${reference}" "${out}/registry.trivy.json"
if [[ "${component}" == pgbouncer ]]; then
  docker run --rm --network=none --cap-drop=ALL --read-only \
    --security-opt=no-new-privileges --entrypoint sh "${reference}" -ceu \
    'test "$(id -u)" = 71; test -x /usr/share/midorivpn; test -r /usr/share/midorivpn/pgbouncer.ini.template; test -x /usr/local/bin/midorivpn-pgbouncer'
fi
docker run --rm -e SYFT_CACHE_DIR=/tmp/syft-cache -e DOCKER_CONFIG=/auth \
  -v "${HOME}/.docker/config.json:/auth/config.json:ro" -v "${out}:/artifacts" \
  ghcr.io/anchore/syft@sha256:03215d0e98b661d0ecbc8575dbc14d65be1743b5de5df6410aecb7e80f95b060 \
  scan "registry:${reference}" -o spdx-json=/artifacts/spdx.json
jq -e '.spdxVersion=="SPDX-2.3" and (.packages|length>0)' "${out}/spdx.json" >/dev/null ||
  die "invalid independent SPDX"
jq -n --arg component "${component}" --arg version "${version}" --arg commit "${GITHUB_SHA}" \
  --arg ref "${approved_ref}" --arg recipe "${recipe}" \
  --arg started "${started}" --arg finished "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  --arg invocation "https://github.com/${GITHUB_REPOSITORY}/actions/runs/${GITHUB_RUN_ID:?}/attempts/${GITHUB_RUN_ATTEMPT:?}" \
  '{buildDefinition:{buildType:"https://slsa-framework.github.io/github-actions-buildtypes/workflow/v1",
    externalParameters:{workflow:{repository:"https://github.com/goastian/midori-vpn-core-dev",ref:$ref,path:".github/workflows/publish-runtime-support.yml"},
      component:$component,runtime_version:$version,product_version:"2.0.0",containerfile:$recipe},
    internalParameters:{github:{event_name:"workflow_dispatch",runner_environment:"github-hosted"}},
    resolvedDependencies:[{uri:("git+https://github.com/goastian/midori-vpn-core-dev@"+$ref),digest:{gitCommit:$commit}}]},
    runDetails:{builder:{id:"https://github.com/actions/runner/github-hosted"},metadata:{invocationId:$invocation,startedOn:$started,finishedOn:$finished},byproducts:[]}}' \
  > "${out}/provenance.json"
cosign sign --yes "${reference}"
cosign attest --yes --type slsaprovenance1 --predicate "${out}/provenance.json" "${reference}"
cosign attest --yes --type spdxjson --predicate "${out}/spdx.json" "${reference}"
docker pull "${tag}" >/dev/null
docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "${tag}" | grep -Fx "${reference}"
[[ "$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "${tag}")" == "${GITHUB_SHA}" ]] ||
  die "support image source label differs"
cosign verify --certificate-identity "${identity}" --certificate-github-workflow-sha "${GITHUB_SHA}" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com "${reference}" > "${out}/signature.verify.json"
for type in slsaprovenance1 spdxjson; do
  cosign verify-attestation --type "${type}" --certificate-identity "${identity}" \
    --certificate-github-workflow-sha "${GITHUB_SHA}" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com "${reference}" > "${out}/${type}.verify.json"
done
jq -e --arg commit "${GITHUB_SHA}" --arg ref "${approved_ref}" --arg component "${component}" --arg version "${version}" '
  def records: if type=="array" then .[] else . end;
  any(records; (.payload|@base64d|fromjson).predicate as $p |
    $p.buildDefinition.externalParameters.workflow.ref==$ref and
    $p.buildDefinition.externalParameters.component==$component and
    $p.buildDefinition.externalParameters.runtime_version==$version and
    $p.buildDefinition.resolvedDependencies[0].digest.gitCommit==$commit)
' "${out}/slsaprovenance1.verify.json" >/dev/null || die "signed provenance source differs"
jq -e 'def records: if type=="array" then .[] else . end;
  any(records; (.payload|@base64d|fromjson).predicate.spdxVersion=="SPDX-2.3")' \
  "${out}/spdxjson.verify.json" >/dev/null || die "signed SPDX differs"
jq -n --arg component "${component}" --arg version "${version}" --arg commit "${GITHUB_SHA}" \
  --arg tag "${tag}" --arg digest "${digest}" --arg reference "${reference}" --arg identity "${identity}" \
  '{schema_version:1,component:$component,version:$version,commit:$commit,pull_ref:$tag,digest:$digest,
    verification_ref:$reference,workflow_identity:$identity,visibility:"private",production_activated:false}' > "${out}/image.json"
(
  cd "${out}"
  sha256sum archive.trivy.json registry.trivy.json spdx.json provenance.json \
    signature.verify.json slsaprovenance1.verify.json spdxjson.verify.json image.json > SHA256SUMS
)
printf 'Verified private signed support image: %s\n' "${reference}"
