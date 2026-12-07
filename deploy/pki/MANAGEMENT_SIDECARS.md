# Fixed-origin management PQ sidecars

Status: optional source integration and **local disposable runtime validation**.
No host services, overlay listeners, firewall rules, active trust or DNS have
been changed. Local candidates are not signed/published production releases.

## Runtime graph

The rootless application pod contains Core and one capability-free nginx/OpenSSL
management sidecar. Both use the pod's loopback, not the host's loopback.

```text
Go caller -> local Ed25519 mTLS -> fixed-origin sidecar
          -> peer overlay ML-DSA-87 mTLS -> peer sidecar
          -> local Ed25519 backend mTLS -> original Core handlers
```

Principal self-management instead uses two local mTLS hops, without an
unnecessary cross-host/self-PQ detour. It still needs the caller identity,
backend identity and normal enrollment/signature/replay authorization.

| Listener inside pod | Purpose | Published host bind |
| --- | --- | --- |
| `0.0.0.0:<MANAGEMENT_HTTPS_PORT>` | Peer PQ ingress | Exact management overlay IP only |
| `127.0.0.1:24444` | Fixed peer origin | Never |
| `127.0.0.1:24445` | Principal self origin; principal only | Never |
| `127.0.0.1:24446` | Core's protected backend | Never |
| `127.0.0.1:24447/livez` | Sidecar worker liveness only | Never |

Sidecar liveness does not claim backend/peer readiness. Sidecar has no Core
dependency; Core waits for sidecar liveness. This avoids a startup cycle while
keeping backend outages visible as 502, not fabricated success.

## Configuration

The existing full profile must also configure all five sidecar values:

```dotenv
MANAGEMENT_PQ_SIDECAR_IMAGE=<reviewed-exact-version-image>
MANAGEMENT_PQ_PKI_DIR=/opt/midorivpn/.config/midorivpn/pki/management-pq
MANAGEMENT_LOCAL_PKI_DIR=/opt/midorivpn/.config/midorivpn/pki/management-local
MANAGEMENT_PQ_PEER_CLIENT_SERIAL=<approved-other-host-PQ-client-serial>
MANAGEMENT_LOCAL_CALLER_SERIAL=<approved-this-host-caller-client-serial>
```

Use the actual issued serials, not example/lab serials. The renderer verifies
the exact role-specific overlay, identity paths, protected backend, allowed
backend URI, finite origin/dial mappings and TCP port collisions. Endpoint
keys are not read/copied by the administrative renderer.

Principal origins map `.2:<port>` to `127.0.0.1:24444` and `.1:<port>` to
`127.0.0.1:24445`; regional maps only `.1:<port>` to `127.0.0.1:24444`.
Real node origins remain their overlay HTTPS URLs, never loopback records.

## Trust and least privilege

- Local ingress requires its local CA chain and the exact approved caller
  serial; peer ingress requires the PQ CA and the exact approved peer-client
  serial. Serial formatting may differ in leading zeroes/case, not identity.
- All TLS hops force TLS 1.3, X25519MLKEM768 and
  `TLS_AES_256_GCM_SHA384`. Only the cross-host hop has ML-DSA authentication.
- Every upstream uses verified chain and IP SAN, an explicit client identity,
  no session reuse, no alternative upstream and no plaintext fallback.
- No arbitrary origin/CONNECT proxy, authorization/signature synthesis, URI
  rewriting or error-to-success interception. Host, raw request target/query
  and body must survive forwarding.
- The sidecar gets only its server/client endpoint keys and public roots.
  It never mounts `caller-client.key`, `backend-server.key`, CA signing keys,
  application signing/data keys or database/Grafana credentials.
- Read-only rootfs, no capabilities/no-new-privileges, bounded writable `/tmp`.
  UID 0 is inside the dedicated user's rootless namespace, not host root.
  Using the namespace owner for nginx avoids needing CHOWN capability; all
  nginx temporary paths are explicitly under `/tmp`.

The stock host nginx management templates have plaintext upstreams and cannot
integrate this mode. `configure-nginx.sh` rejects protected-backend/sidecar
environments instead of installing those incompatible templates. Public
ingress and retirement of old management listeners require separate review.
Do not delete old listeners/trust or reload host nginx just to bypass this gate.

## Images and verification

Core candidates must have `org.goastian.midorivpn.management-backend=1`; rc.11
does not. The sidecar image is built from `Containerfile.sidecar`, with pinned
nginx 1.31.10 and patched OpenSSL 3.5.10, and has
`org.goastian.midorivpn.management-sidecar=1`. Validate immutable digests,
scans, SPDX, provenance and signatures before production loading. The new
sidecar now has its own private tag-driven publication job: two independent
clean OCI builds, archive scan before push, a matching rebuilt registry digest,
private-visibility check, registry scan, independent SPDX and Cosign
signature/SLSA/SPDX attestations with immediate verification. Core bundle
publication depends on its success and records the sidecar digest. Actual
publication evidence is still required; implementing the job does not prove a run.

Unit/host tests verify both profiles, fixed origins, identity/mount boundaries,
encoded-key-safe forwarding configuration, rejection of unsafe/partial inputs,
overlay-only publication, Core ordering and real Quadlet generation.

The local runtime test uses entirely disposable Ed25519/ML-DSA keys in a
`network=none` pod, no published ports and the production Go TLS/router/Health
middleware via a lab-only probe. Observed:

- valid signed Health: 200; replay/body/query modification/missing signature:
  401; non-management route: 404;
- same-CA, wrong local caller serial: 403;
- same-CA, wrong backend-client URI: 502; restore correct identity: 200;
- backend stopped: 502; both local hops used the required TLS/group/cipher.

This loads the ML-DSA identities into the actual nginx runtime, but the
principal self-path does **not** negotiate the cross-host PQ hop. The separate
direct host-to-host test remains mandatory, including exact source/destination
firewall scoping, peer serial/SAN rejection and no workstation traffic relay.
Real peer operations, enrollment, durable replay, restart/rotation/recovery,
WireGuard/VPN traffic, CA recovery backups and renewal remain activation gates.

Commands:

```sh
python3 -B -m unittest discover -s deploy/host -p test_render_management_sidecars.py -v
bash scripts/test-host-deploy.sh
python3 -B scripts/test-management-sidecar-runtime.py \
  --sidecar-image <prebuilt-sidecar-candidate> --probe-image <disposable-probe-image>
```

The probe image contains `cmd/pq-signed-probe`, not the production entrypoint.
It must never be published/deployed as Core. New management probe modes require
their disposable `LAB_ONLY` marker and bind only pod loopback.

The disposable probe additionally accepts `LAB_MANAGEMENT_ROLE` and
`LAB_MANAGEMENT_TARGET_ROLE` (`principal`/`regional`) and
`LAB_MANAGEMENT_PORT` (`8443` or isolated test port `28443`). Only the two
approved overlay IPs can be targeted. Regional self-routing is rejected.
This supports direct server-to-server tests without a workstation traffic
relay; it does not start listeners, change trust or authorize firewall changes.

The generic `apply-deployment.sh` rejects this protected mode **before** host
preparation, environment installation or service changes. Its legacy Nginx and
Quadlet-upgrade orchestration is not the reviewed Podman 4.9/plain-systemd
production path. Use the separately reviewed exporter and public-ingress steps.
