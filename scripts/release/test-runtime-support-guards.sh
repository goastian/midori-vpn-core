#!/usr/bin/env bash
# Negative authorization checks: no registry/build/signing operation is allowed.
set -Eeuo pipefail
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
temporary_root="${TMPDIR:-/tmp}"
[[ ! -d /tmp/opencode ]] || temporary_root=/tmp/opencode
work="$(mktemp -d "${temporary_root}/midori-runtime-guards.XXXXXX")"
trap 'rm -f -- "${work}/failure.log"; rmdir "${work}"' EXIT
reject() {
  local expected="$1" component="$2" repository="$3" ref="$4" sha="$5"
  if GITHUB_REPOSITORY="${repository}" GITHUB_REF="${ref}" GITHUB_SHA="${sha}" \
    bash "${root}/scripts/release/publish-runtime-support.sh" "${component}" > "${work}/failure.log" 2>&1; then
    printf 'FAIL: unauthorized publication was accepted.\n' >&2
    exit 1
  fi
  grep -Fq "${expected}" "${work}/failure.log" || { cat "${work}/failure.log"; exit 1; }
}
reject 'unsupported runtime component' arbitrary goastian/midori-vpn-core-dev refs/tags/runtime-2.0.0-20261206 ''
reject 'Core correction requires its own immutable ref' core goastian/midori-vpn-core-dev refs/tags/runtime-2.0.0-20261206 ''
reject 'Core correction requires its own immutable ref' core goastian/midori-vpn-core-dev refs/tags/core-correction-2.0.0-20261206 ''
reject 'Core correction requires its own immutable ref' core goastian/midori-vpn-core-dev refs/tags/core-logout-2.0.0-ops.2 ''
reject 'Core correction requires its own immutable ref' core goastian/midori-vpn-core-dev refs/tags/core-proxy-expiry-2.0.0-ops.3 ''
reject 'Core correction forbids other components' postgres goastian/midori-vpn-core-dev refs/tags/core-proxy-device-revocation-2.0.0-ops.4 ''
reject 'checkout differs' core goastian/midori-vpn-core-dev refs/tags/core-proxy-device-revocation-2.0.0-ops.4 0000000000000000000000000000000000000000
reject 'pooler correction forbids other components' grafana goastian/midori-vpn-core-dev refs/tags/runtime-pooler-2.0.0-20261206 ''
reject 'checkout differs' pgbouncer goastian/midori-vpn-core-dev refs/tags/runtime-pooler-2.0.0-20261206 0000000000000000000000000000000000000000
reject 'observability retry forbids other components' postgres goastian/midori-vpn-core-dev refs/tags/runtime-observability-2.0.0-20261206 ''
reject 'checkout differs' grafana goastian/midori-vpn-core-dev refs/tags/runtime-observability-2.0.0-20261206 0000000000000000000000000000000000000000
reject 'private repository required' postgres goastian/midori-vpn-core refs/tags/runtime-2.0.0-20261206 ''
reject 'immutable operational tag required' postgres goastian/midori-vpn-core-dev refs/heads/dev ''
reject 'immutable operational tag required' postgres goastian/midori-vpn-core-dev refs/tags/v2.0.0 ''
reject 'operational commit required' postgres goastian/midori-vpn-core-dev refs/tags/runtime-2.0.0-20261206 mutable
reject 'checkout differs' postgres goastian/midori-vpn-core-dev refs/tags/runtime-2.0.0-20261206 0000000000000000000000000000000000000000
printf 'Runtime support rejects arbitrary components, public repos, mutable/product refs and substituted commits.\n'
