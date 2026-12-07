# Host-local management mTLS identities

Status: host keys/CSRs were prepared on 2026-12-04. The operator issued the
nine certificates on 2026-12-05; local validation and host placement passed.
Placement does not activate these trust anchors or management listeners.

Scope: prepare identities for the Go-compatible **local** TLS hops of each
management sidecar path. This does not replace or weaken cross-host ML-DSA-87
mTLS, change system trust, start listeners, or activate Core/VPN traffic.

## Trust and profiles

Use two distinct Ed25519 CAs: one for the principal and one for
Astian/regional. Their private keys stay encrypted on the operator workstation,
separate from the definitive PQ root, observability PKI and website PKI.
Never use the PQ root as the local Go trust anchor.

| Host | Endpoint identity | Purpose | Exact IP SAN |
| --- | --- | --- | --- |
| principal | caller-client | clientAuth | URI only |
| principal | to-principal-server | serverAuth | 10.254.240.1 |
| principal | to-regional-server | serverAuth | 10.254.240.2 |
| principal | backend-client | clientAuth | URI only |
| principal | backend-server | serverAuth | 127.0.0.1 |
| regional | caller-client | clientAuth | URI only |
| regional | to-principal-server | serverAuth | 10.254.240.1 |
| regional | backend-client | clientAuth | URI only |
| regional | backend-server | serverAuth | 127.0.0.1 |

Each leaf also has the exact URI
`spiffe://vpn.astian.org/local-management/<host-role>/<endpoint-identity>`.
Keys are distinct, leaves are CA:FALSE/digitalSignature and have only their
specified EKU. The outbound sidecar server SAN represents the **real destination
origin**, not its loopback dial address. Do not reuse one broad-SAN server key
across destinations.

CA validity: 365 days, pathlen 0. Leaf validity: 30 days. No automatic renewal
is implemented by this preparation; recovery and renewal remain activation
gates. Runtime endpoint keys are unencrypted 0600 PEM inside a 0700 directory,
while CA keys must remain encrypted and never reach hosts/containers.

## Host preparation

Run `local-management.py prepare --role principal|regional --output-dir
/opt/midorivpn/.config/midorivpn/pki/management-local` as the host's dedicated
`midorivpn` user. It uses the existing pinned OpenSSL 3.5.10 tooling container,
with no networking, no capabilities and no-new-privileges. It mounts only the
new destination directory and refuses overwrites.

All private `.key` files stay on their originating host. Transfer only the
individual `.csr` files and `public-csrs.json` to:

```text
~/.local/share/astian/pki/vpn-local-management-2026/csr/principal/
~/.local/share/astian/pki/vpn-local-management-2026/csr/regional/
```

The public manifest records CSR and public-key hashes. Verify hashes and
self-signatures locally before issuance. Never tar/copy the complete host PKI
directory: it contains private keys.

## Local operator ceremony

From the Core checkout, **in your own local interactive terminal**:

```sh
bash deploy/pki/issue-local-management.sh
```

This creates two **new** encrypted CA keys under `roots/principal` and
`roots/regional` in the local base above, and public certificates under
`issued-YYYYMMDD/principal` and `issued-YYYYMMDD/regional`.
Type `CREATE-LOCAL-CAS` to confirm and enter the passwords directly in OpenSSL.
No password is taken through chat, arguments, environment or plaintext files.

It validates all nine Ed25519 CSRs against the host manifests before asking for
passwords. CSR subjects/extensions are not trusted: fixed subject/SAN/EKU
profiles are applied with `-copy_extensions none`. Chain, server IP and correct
versus wrong EKU are checked; public certificate checksums are written per host.

Never export `roots/*/root.key`. Preserve interrupted output and inspect it;
the ceremony refuses existing destinations rather than silently replacing CAs.
It is an initial-issuance ceremony, not a renewal service. Back up the encrypted
CAs independently and verify recovery before installing production trust.

The terminal is opened unbuffered before creating output directories: real
TTYs cannot seek, so a buffered read/write open is invalid. Regression checks
cover a real pseudo-terminal and failure before output creation. If an older
attempt left empty `roots`/`issued-*` directories, inspect and preserve them
under distinct interrupted-attempt names; never overwrite or discard material
from a partially completed issuance.

## Installation and remaining boundaries

Return only the matching host's public root/leaves after reviewing root
fingerprints. Verify every certificate matches its existing host-private key
and the expected SAN/EKU/URI/expiry before attaching it to any listener.
Mount only each process's specific endpoint keys and public trust; never mount
the CA signing key or the complete private PKI directory.

Reviewed SHA-256 roots for the issued set:

- Principal: `F4:A5:BE:4A:4C:9F:D1:3C:93:77:7E:27:8E:1E:E6:81:49:BD:D2:A9:CF:99:6B:D5:CE:08:0D:0E:64:4C:35:7F`.
- Regional: `82:95:4C:47:16:1A:69:74:E9:43:59:05:5F:6F:96:C7:EC:17:26:B1:93:77:FA:2D:16:1B:AC:36:C7:1F:15:79`.

Leaves expire 2027-01-04 around 03:14 UTC. The earlier cross-host PQ leaves
expire on 2027-01-03; these are different PKIs/renewal obligations.

The role-matching public roots/leaves and checksum manifests were placed in
`/opt/midorivpn/.config/midorivpn/pki/management-local/` on each host.
All nine certificates matched the original host-private keys and public CSR
manifests during read-only preflight. Installed-path chain/purpose/IP checks,
0600 files, 0700 directories and dedicated-account ownership passed afterward.
No CA private key or endpoint private key crossed hosts. Existing private keys
were not rewritten; no environment, active trust store or listener changed.
Both dedicated accounts still had no running containers; Payments returned
200 and inactive VPN auth-config returned 503.

Twelve local tests passed, including pinned-root rejection, refusing a second
placement and rejecting a late invalid leaf before publishing any public file.
Independent CA recovery backups and automatic renewal remain unverified gates;
neither certificate placement nor the earlier disposable TLS lab proves the
complete production management/backend listener works.

`local-management.py install` runs as the dedicated identity owner with
`--role`, `--issued-dir`, `--identity-dir` and the explicit reviewed
`--expected-root-sha256`. Stage only that host's public `.crt` files and
`SHA256SUMS`, not the output directory's extension files or any private key.
The installer mounts existing identities and staged certificates read-only
for preflight. It checks the pin, checksums, root/leaf constraints, lifetime,
exact SAN, EKU and real host key/manifest pairing before publishing any public
file. It refuses overwrites and makes no listener/environment/trust-store
change. Existing private key contents must remain unchanged.

Issuer trust alone is not identity authorization. Production sidecars/backend
must also authorize the exact client identity and fixed routes, retain signed
application requests and replay checks, require TLS 1.3 and fail closed on
backend certificate/identity failure. Wrong local host CA, SAN or client must
be rejected in actual runtime tests before activation.

Core's main API listener remains HTTP. A separate optional
[management mTLS backend](MANAGEMENT_BACKEND.md) is now implemented in source;
it has not been released/activated on the hosts. Preparing certificates does
not enable it. Protected sidecar integration and process/network isolation
still require review; do not wire a lab backend or bypass local TLS to claim
production readiness.

Tests:

```sh
python3 -B -m unittest discover -s deploy/pki -p test_local_management.py -v
```

These include real disposable Ed25519 certificate issuance, fixed SAN/CA:FALSE
despite hostile CSR extensions, wrong-purpose rejection, wrong-host CA rejection
and preparation/interactive boundaries. They are not a cross-host handshake or
VPN connectivity test.
