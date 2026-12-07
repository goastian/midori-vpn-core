# Protected local management backend

Status: source implementation and isolated tests, **not activated on hosts**.
The published rc.11 images do not contain this listener. A separately approved,
immutable candidate and the production PQ sidecars are still required.

## Configuration

The five settings are optional only as an entirely empty group. Enabling any
requires all five, an explicit deployment profile, absolute certificate paths,
and a literal `127.0.0.1` non-privileged port without TCP listener collisions.

Example for the principal, after completing all deployment gates:

```dotenv
MANAGEMENT_BACKEND_ADDR=127.0.0.1:24446
MANAGEMENT_BACKEND_TLS_CERT=/opt/midorivpn/.config/midorivpn/pki/management-local/backend-server.crt
MANAGEMENT_BACKEND_TLS_KEY=/opt/midorivpn/.config/midorivpn/pki/management-local/backend-server.key
MANAGEMENT_BACKEND_CLIENT_CA=/opt/midorivpn/.config/midorivpn/pki/management-local/root.crt
MANAGEMENT_BACKEND_ALLOWED_CLIENT_URI=spiffe://vpn.astian.org/local-management/principal/backend-client
```

The regional profile is `core-node` and requires the exact URI ending in
`regional/backend-client`. A same-CA caller certificate or another host's role
does not authorize the ingress sidecar's backend hop.

Loopback here is **inside the isolated application pod**. The ingress sidecar
must share that private network namespace to reach the backend. Do not publish
the backend port, bind it publicly, register it as a node's advertised address,
or point the host's legacy HTTP upstream at it. Node origins remain their
reviewed overlay HTTPS addresses through the fixed-destination local routes.

The renderer passes only the necessary server identity/public client CA to
Core, read-only; shared public CA paths are mounted once. Core does not receive
the sidecar's `backend-client.key` or any CA signing key.

## Enforcement

- TLS identity/key loading occurs before WireGuard initialization; private keys
  must be regular, non-symlink 0600 files.
- TLS 1.3, X25519MLKEM768, normal client-chain/EKU verification and exact
  verified SPIFFE URI authorization. HTTP/1.1 only on this listener.
- The Go local listener uses Go's TLS 1.3 cipher policy. The cross-host PQ
  profile remains separate and unchanged; the production OpenSSL sidecar must
  enforce its reviewed cipher/group profile and negotiated hops must be tested.
- Principal admits exact enrollment/heartbeat/desired-state methods plus the
  signed Core peer/stats API; regional admits only the Core peer/stats API.
  `/health` is available here only with a valid signed node request.
- No public OIDC, admin/user Control, billing, metrics or generic proxy routes
  are dispatched by this listener.
- Original handlers, signed request verification, enrollment/fleet identity
  checks and replay storage remain authoritative. mTLS never grants application
  permissions or manufactures an application signature.
- With the backend enabled, management namespaces are removed from the
  ordinary HTTP listener: there is no plaintext management fallback. Public
  health/readiness and OIDC/user routes keep their existing behavior.
- A backend listener error terminates Core rather than silently continuing
  without the protected management listener.

With all five settings empty, existing deployments retain their previous
listener behavior. The source does not silently enable a new service.

## Verification and activation boundary

Tests exercise real Go TLS handshakes, the real Core health handler and signed
middleware: correct backend identity succeeds; missing/wrong-role/wrong-CA/
wrong-EKU clients, wrong server SAN, TLS 1.2 and non-hybrid exchange fail.
Valid mTLS without an application signature and signed replays are rejected.
API tests cover route/method boundaries, encoded peer keys, fresh signed
body/query tampering and the HTTP bypass closure.

Observability keeps its separate configured CA/URI and previous behavior; its
existing tests run against the shared TLS verification helper as a regression
check. Control reachability probes now sign their `/health` requests and fail
closed without an initialized signer.

This does not certify the full `vpn-core` process with real WireGuard,
cross-host PQ sidecars, actual enrollment, restart/rotation/recovery, billing,
or client VPN traffic. Do not deploy legacy nginx management templates with
their plaintext upstream as though they integrate this backend. Complete the
fixed-route sidecar units, runtime tests, CA backup/renewal and release gates
before activating or changing any existing management trust.

The optional [PQ sidecar renderer and local runtime test](MANAGEMENT_SIDECARS.md)
now provide the next source-integration step. Direct inter-host validation and
signed publication remain pending; this is not a production activation record.

Observed verification on 2026-12-05:

- Full Go race suite with disposable PostgreSQL 19 and Redis 8.10.3, including
  repository/control integration tests and the CI no-skips gate for those
  packages.
- Go mod verification, vet, Staticcheck, Govulncheck (no vulnerabilities found)
  and production binary compilation.
- Host rendering tests, six native-systemd exporter tests, twelve PKI tests,
  ShellCheck, provider profile tests and OpenAPI lint/router checks.
- The pre-existing kernel firewall test was not run: it requires its separate
  disposable NET_ADMIN namespace. Ordinary command packages without tests are
  still compiled. No real WireGuard or production listener was activated.
