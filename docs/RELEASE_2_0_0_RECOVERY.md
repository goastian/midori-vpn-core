# Approved 2.0.0 publication recovery

The operator authorized a separate pinned signing identity after publication
run `47531198625` stopped between sidecar upload and signing: the package REST
visibility lookup returned 404 immediately after creating the first package.
Its retry correctly refused the existing version. No unsigned image was
deployed and no product Git tag or registry image is to be replaced.

## Fixed authorization

- Application ref: `v2.0.0`, Core commit
  `a372f8192702b5cdae27ed141b0574d139c37cf9`.
- The four-repository manifest must match SHA-256
  `426ba77d4a99e6510b1ee8829bdf369cb8e57b7f15b53d812f1bb409539ed888`.
- Existing sidecar:
  `ghcr.io/goastian/midori-vpn-management-pq@sha256:fc2b65e4fc9a4e9263bc4aa8ed5c7409641c14c76bb50b9052514d31b86408e6`.
- Existing, already signed Control:
  `ghcr.io/goastian/midori-vpn-control@sha256:91c4b995785263ce57e2913b0a1300bcce828e02ef9b41fec35aa9cc3ca43646`.
- Additional signing identity:
  `https://github.com/goastian/midori-vpn-core-dev/.github/workflows/recover-2.0.0.yml@refs/tags/recovery-2.0.0-20261205`.

The operational recovery tag is annotated, points to the reviewed recovery
commit and must never be moved. It is not another product version or RC.
The dispatcher rejects public repositories, mutable refs and missing explicit
confirmation. It checks out the original application separately and refuses
application-code or database-schema changes in the operational tree.

## Recovery, not an immutability bypass

Both images are rebuilt independently twice from the frozen application and
original build epoch. The sidecar rebuild must reproduce the existing approved
digest, and the existing registry tag must resolve to that same digest. **The
sidecar has no push path.** Core is pushed only if 2.0.0 does not exist; an
existing Core version can only be reused if it matches both clean builds.

Archives are scanned before any new image publication. Registry images are
scanned again and receive independent nonempty SPDX SBOMs, Cosign signatures
and SLSA/SPDX attestations. Control retains its original signing identity.
Package lookup failures are errors, never treated as an absent version.

The recovered deployment bundle records both the original application commit
and the operational workflow commit. Verification requires the exact additional
identity, GitHub OIDC issuer and operational certificate SHA, as well as the
exact manifest/digests above. Signed SLSA must bind **both** source commits;
a valid signature with substituted provenance is rejected.

The recovery verifier is shipped in the checksummed operational bundle.
Tests exercise modified manifests, digests, refs, identities, workflow SHAs,
signatures and provenance without contacting production or a registry.

Publication success is not production activation or real VPN acceptance.
The plain-systemd host deployment, canonical environments, observability,
enrollment, key recovery/renewal and real VPN/billing acceptance remain
separate gates. No CA signing keys, application secrets or host package
upgrades are involved in this recovery.
