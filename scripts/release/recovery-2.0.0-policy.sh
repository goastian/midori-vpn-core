#!/usr/bin/env bash
# Operator-approved, one-release recovery policy. Never broaden to arbitrary
# workflow identities, mutable branches, source revisions or existing digests.
readonly RECOVERY_200_REF=refs/tags/recovery-2.0.0-20261205
readonly RECOVERY_200_IDENTITY=https://github.com/goastian/midori-vpn-core-dev/.github/workflows/recover-2.0.0.yml@refs/tags/recovery-2.0.0-20261205
readonly RECOVERY_200_SOURCE=a372f8192702b5cdae27ed141b0574d139c37cf9
readonly RECOVERY_200_MANIFEST=426ba77d4a99e6510b1ee8829bdf369cb8e57b7f15b53d812f1bb409539ed888
readonly RECOVERY_200_SIDECAR=sha256:fc2b65e4fc9a4e9263bc4aa8ed5c7409641c14c76bb50b9052514d31b86408e6
readonly RECOVERY_200_CONTROL=sha256:91c4b995785263ce57e2913b0a1300bcce828e02ef9b41fec35aa9cc3ca43646
readonly RECOVERY_200_RUN=47531198625

recovery_200_validate() {
  local release="$1" manifest="$2" actual
  actual="$(sha256sum "${manifest}")"
  [[ "${actual%% *}" == "${RECOVERY_200_MANIFEST}" ]] || return 1
  jq -e --arg ref "${RECOVERY_200_REF}" --arg identity "${RECOVERY_200_IDENTITY}" \
    --arg source "${RECOVERY_200_SOURCE}" --arg manifest "${RECOVERY_200_MANIFEST}" \
    --arg sidecar "${RECOVERY_200_SIDECAR}" --arg control "${RECOVERY_200_CONTROL}" \
    --argjson original_run "${RECOVERY_200_RUN}" '
    .release_version == "2.0.0" and .git_tag == "v2.0.0" and
    .recovery.workflow_ref == $ref and
    (.recovery.workflow_commit | test("^[0-9a-f]{40}$")) and
    .recovery.source_commit == $source and .recovery.manifest_sha256 == $manifest and
    .recovery.original_run == $original_run and
    .images.sidecar.digest == $sidecar and .images.control.digest == $control and
    .images.core.workflow_identity == $identity and .images.sidecar.workflow_identity == $identity
  ' "${release}" >/dev/null
}
