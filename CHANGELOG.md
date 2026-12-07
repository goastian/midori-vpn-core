# Changelog

## 2.0.0 - Unreleased

### Governance

- Define the initial limited beta as one principal/local Core, Linux Desktop
  over WireGuard and Firefox/Chromium extension over authenticated HTTPS
  CONNECT. Add a transport-only deployment preset while deferring other
  transports and multi-node acceptance without removing their implementations
  or bypassing security, management, recovery or client release gates.
- Added a dated project status review with pending regional, client and
  database acceptance, expired extension tooling exceptions and validation
  limits; removed obsolete next-candidate numbers from release runbooks.
- Added repository-local security and contribution policies, reconciled the
  canonical AGPL-3.0-or-later license text and made public release status
  distinguish source implementation, deployment certification and pending
  release gates.

### Security

- Close authenticated proxy CONNECT and WebSocket connections at the signed
  credential's expiration, including already-open tunnels. This limits their
  lifetime without changing credential scope or the device revocation policy.

- Send logout refresh-token revocation requests to Authentik's advertised
  `/application/o/revoke/` endpoint and log provider rejection separately
  from acceptance. Local logout remains independent of provider availability.

- Correct central WireGuard health for protected management deployments by
  querying existing signed interface statistics instead of forbidden public
  readiness. Preserve mTLS/PQ, anti-replay, deadlines and placement gates;
  reject inventory key/listener mismatches. Publish as a new operational Core
  image revision without replacing the signed `2.0.0` artifact.

- Honor the operator's explicit initial deployment scope without Prometheus or
  Grafana using a strict host-only collector opt-out. Retain Core private mTLS,
  default compatibility and all applicable image-verification gates.

- Add an opt-in, exact-origin Payments route confined to the principal pod,
  preserving the HTTPS hostname and certificate verification without changing
  CDN protection or the host resolver; reject unapproved origin addresses.

- Add the explicitly approved, dry-run-first registration of only the technical
  Payments VPN service, with no credential output or rotation, transaction
  guards, encrypted round-trip and independent real-database restore rehearsal.
  Preserve existing users, permissions, catalog and financial records.

- Fix canonical private metrics startup: give the Core pod its certificate's
  DNS alias, preserve nonsecret Grafana provisioning readability through plain
  systemd export, and explicitly initialize dedicated metrics volume ownership.
  Recheck mTLS scrapes and dashboard queries across separate private containers.

- Add a manually authorized immutable operational publication for the five
  patched runtime dependencies, with two clean builds, scan-before-push,
  digest-preserving retries, private visibility checks and pinned Cosign/SLSA
  verification. Product tags and production services remain unchanged.

- Add pinned Prometheus/Grafana security builds with patched Go dependencies,
  the upstream Grafana OpenFGA logger adapter, and a purpose-scoped Grafana
  image that retains its required official Prometheus plugin. Exercise real
  mTLS scrapes, queries, provisioned dashboards and anonymous rejection locally
  without changing production trust or the immutable 2.0.0 application images.

- Refresh the auxiliary PgBouncer container's pinned BusyBox and OpenSSL
  packages to fix CVE-2026-140044, CVE-2026-107494 and CVE-2026-124709 without
  changing the frozen 2.0.0 Core/Control images or host packages.
- Add pinned PostgreSQL/Redis security recipes, rebuild PostgreSQL's gosu
  helper with the patched Go toolchain, and fix capability-free datastore
  startup/persistence by running each process as its image's service user.
  Restrict Podman ownership adjustment to the dedicated VPN volumes.

- Prepare independent production observability identities with host-local
  endpoint keys, public-only CSR exchange and operator-terminal encrypted CA
  issuance; keep management trust and running services unchanged.

- Add an operator-approved, one-release 2.0.0 signing recovery with a pinned
  operational identity. Reproduce and reuse the exact existing sidecar digest
  without an image push, preserve the four product tags, and bind signatures
  and provenance to both frozen application and operational commits.

- Include the management sidecar in the reproducible private 2.0.0 supply chain,
  with pre-publication scanning, immutable digest checks, Cosign signatures and
  SLSA/SPDX attestations. Bind its runtime lock to the Core source revision and
  reject unverified sidecar overrides. Protected deployments reject the legacy
  host-preparation path before host changes.

- Adapt public-main HTTP/WebSocket forwarding to signed regional credentials,
  defaulting to disabled and reusing CONNECT's stricter pinned public-IP policy.
  Remove proxy tunnel byte/duration events and fail closed on exit-route lookup
  errors. Do not replace the distributed credential contract with the public
  branch's shared-PostgreSQL proxy-session model.

- Render optional fixed-origin PQ management sidecars with scoped caller/peer
  serial authorization, protected backend identities, read-only least-privilege
  mounts and overlay-only publication. Validate signed local forwarding and
  rejection/outage behavior in disposable containers; cross-host activation,
  release signatures and real VPN acceptance remain separate gates.

- Add an optional loopback-only management mTLS backend with profile-scoped
  client identity and route authorization, signed health probes and no HTTP
  management bypass when enabled. Keep enrollment/signature/replay checks,
  separate observability trust and existing disabled-profile behavior.
  Source and isolated checks do not activate or certify production sidecars.

- Require the exact `vpn-users` group before HTTP JIT provisioning and
  WebSocket admission. Restrict VPN administrator permissions and administrator
  WebSocket limits to `vpn-admins`, without implicit global Authentik privileges.
  Token-only validation now shares the claims/admission validator and rejects
  identities without a subject.
- Reject enabled proxy deployments without declared TLS before rendering units;
  the Nginx stream renderer also rejects an incompatible TLS backend and a
  public/backend host-port collision instead of generating unusable ingress.
- Refresh compatible Go dependencies, including pgx 5.13, migrate 4.20.1,
  JWX 3.4, Redis client 9.23 and the WireGuard implementation. Keep Go 1.27.4
  and the deliberately pinned QUIC/MASQUE compatibility pair.
- Align scanners and supply-chain tooling with Govulncheck 1.9, Trivy 0.76.2,
  Syft 1.57.1 and Cosign 3.1.4, and refresh verified GitHub Action commit pins.
- Refresh isolated PostgreSQL/Redis CI services to 18.7/8.10.3 and PgBouncer's
  Alpine/OpenSSL/client packages. Update gateway builders and the strongSwan
  runtime to 6.1.0; image builds do not certify live transport operation.
- Require the intended OAuth audience for JWT, WebSocket and introspection,
  including cache hits; provider rejections no longer fall through to another
  introspection endpoint. `azp` does not substitute for `aud`.
- Install atomic, interface-scoped WireGuard isolation before enabling peers;
  block namespace services and peer forwarding, with explicit gateway-only DNS.
  Filter failures abort startup and attempt to disable the interface.
- Update pinned Core builders to Go 1.27.4 and runtime Alpine 3.24.4/OpenSSL
  3.5.9, and refresh the affected Go networking/crypto dependencies. Exclude
  private workspace data and nested clients from the container build context.
- Audit log writes that fail (`admin_handler.go`, `connection_handler.go`,
  `client_certificate_handler.go`, `device_handler.go`, `mesh_handler.go`,
  `node_plane_handler.go`, `jobs.go`, `trusted_extension_handler.go`) are now
  logged with `slog.Warn` through a new `AuditRepo.LogBestEffort` helper
  instead of being silently discarded; the underlying administrative or user
  operation still succeeds independently of the audit write.
- Audit metadata encoding failures no longer persist empty events, and warning
  logs contain safe failure codes rather than private SQL/provider diagnostics.
- Private Core and Control candidates now use keyless Cosign OCI attestations
  for SLSA v1 provenance and SPDX, with immediate identity-bound verification,
  instead of GitHub's plan-restricted private artifact-attestation API.
- Pinned Syft scans now consume the temporary GHCR login through an explicit
  read-only `DOCKER_CONFIG` mount when generating SPDX for private images.
- Private OCI publishers now verify GHCR's effective package visibility with
  the supported read endpoint and reject the nonexistent visibility PATCH.
- Removed metrics from the public Core router and added a dedicated TLS
  1.3/mTLS observability listener. Core verifies both the private client CA and
  an exact Prometheus SPIFFE URI SAN; regional deployment rejects client keys
  and binds the fixed fleet port only to an explicit private address.
- Replaced shared HMAC proxy/WSS/MASQUE credentials with canonical Ed25519
  `mvpn2` tokens carrying issuer, audience, user, persistent device, server,
  cluster, `iat`, `exp`, `jti` and rotating `kid`. Regional gateways receive
  only a dedicated public trust store and fail closed on scope mismatch; the
  legacy HMAC format is development-only behind explicit opt-in.
- Control now issues strict canonical desired-state revisions signed with
  Ed25519 under a dedicated domain. Enrolled Core nodes verify target, time,
  version, local capabilities and a contiguous anti-rollback chain before an
  atomic private last-known-good activation; nodes without valid intent fail
  closed for new peers while established tunnels remain intact.
- Core nodes now generate and atomically retain a private Ed25519 identity,
  enroll through a short-lived one-use credential whose plaintext is never
  stored by Control, and sign domain-separated node-to-Control requests with a
  timestamp, body digest and Redis-consumed nonce. Reuse, replay, expiry,
  identity collision and database-backed node revocation fail closed.
- WireGuard PSKs are now encrypted at rest with versioned
  XChaCha20-Poly1305 records bound to their table and row. Control requires a
  principal-only 32-byte data key, writes ciphertext exclusively, limits
  decryption to reconciliation and authorized exports, and migrates legacy
  plaintext through a verified, resumable backfill.
- Added persistent per-installation device identities with UUID ownership,
  explicit client types and non-unique HMAC adapter references. Raw MAC
  addresses are rejected by the API contract and never stored.
- HTTP access logs now record only the method and normalized path plus response metrics. OAuth callback query parameters, client addresses, headers and request bodies are never written to the access log.
- Extension trust now distinguishes unknown, trusted and administratively revoked origins. Revoked installations are denied before an OAuth code is exchanged, and administrators can list, revoke and restore exact extension origins through protected endpoints.
- CONNECT target validation now resolves once and dials only the validated public IP answers, rejects mixed public/private DNS results and reserved ranges, and omits browsing targets, users and client addresses from proxy logs.
- Browser-extension CORS now accepts only explicitly configured or database-registered exact origins. The one first-use exception is limited to the PKCE token callback, and trusted-origin persistence now matches the deployed `created_at`/`updated_at` schema.
- Public readiness now exposes only aggregate state. PostgreSQL/Redis latency and WireGuard interface diagnostics moved behind the authenticated administrator API, and Nginx explicitly refuses public `/metrics` requests.
- Added a shared OpenVPN/IKEv2 client PKI based on device-generated ECDSA CSRs. Core signs and revokes public certificates, publishes a CRL, enforces per-account certificate limits, and never receives or stores device private keys.
- HTTPS-only CONNECT proxy contract with TLS required either directly or at the trusted host Nginx endpoint.
- Proxy authentication now accepts only short-lived `vpn-proxy` scoped credentials; general access tokens are rejected.
- WSS and MASQUE relays require short-lived `vpn-tunnel` credentials bound to the user, active peer and selected server.
- Replaced the shared Core token with Ed25519 node identities, timestamped requests, Redis-backed nonce replay protection and immediate revocation.
- Removed server-side key generation, unsigned node headers, development token bypasses and the extension's extractable PBKDF2 token-key fallback.

### Operations

- Audit the shared Payments/VPN identity in read-only transactions and document
  a proposed Authentik UUID migration that preserves local account keys and
  financial relationships. Require callback-linking hardening and reviewed
  backups before changing subjects; no production identity updates applied.

- Document the staged private principal OIDC fragment and read-only provider
  checks, distinguishing Core's application URL from the global token issuer.
  Preparation does not activate login, change subjects or alter free admission.

- Patch the Core container's matching BusyBox/OpenSSL runtime packages for
  the vulnerabilities that blocked the rc.10 Control image. Keep host packages,
  existing services, scan thresholds and old release tags unchanged.

- Install and verify the operator-issued principal/regional management
  certificates without changing active host trust. Add optional origin-scoped
  local mTLS routing so Core keeps real private peer URLs through fixed PQ
  sidecars, including distinct principal self-management and regional paths.
- Correct quoting of the billing 401 OpenAPI description so a comma is not
  parsed as an extra YAML response property; no API behavior changes.

- Prepare host-generated management PQ endpoint CSRs and operator-only local
  issuance under the approved encrypted root, with fixed SAN/EKU profiles and
  no server-side CA key transfer or automatic trust activation.

- Add a build-time export to ordinary systemd services for the approved Podman
  4.9 VPN deployment, preserving startup health gates, migration ordering and
  container security settings.

- Document local ML-DSA-87 root validation without exporting the encrypted key
  or activating trust. Account for Quadlet `Pod=` support in the runtime.

- Prepare operator-confirmed local encrypted ML-DSA root generation when vault
  custody/backups are explicitly deferred. Require a real local terminal and
  direct OpenSSL password prompts; never create a colocated password file or
  claim online generation is an offline ceremony.

- Document WireGuard management peer migration, rollback and direct
  connectivity checks.

- Verify signed requests directly through both PQ sidecars to the
  real Core authentication middleware and health handler over protected local
  mTLS. Confirm replay/body/query/signature rejection and fail-closed backend
  identity/outage behavior without activating production VPN services.

- Add optional verified management mTLS client identities for both Core and
  enrolled-node outbound requests, with paired configuration, protected key
  files and read-only Quadlet mounts. Keep signed-request/replay checks enabled;
  production sidecar routing remains unactivated.

- Validate an isolated Go-to-local-mTLS/OpenSSL-to-PQ-mTLS sidecar bridge between
  hosts, including certificate identity pins and upstream verification
  failures. Preserve the native Go/runtime and real Core integration boundaries.

- Verify direct source/destination-restricted PQ mTLS between hosts,
  including negative authentication/protocol cases and removal of temporary
  firewall/listener exposure. Keep Go and production CA migration gates open.

- Record Go 1.27.4 PQ certificate interoperability limits with the isolated
  nginx listener; preserve production trust and verification on failure.

- Add a digest-pinned loopback-only rootless nginx PQ/mTLS laboratory listener,
  with an hour runtime limit and no boot activation or host nginx changes.

- Add an isolated, disposable ML-DSA-87/TLS hybrid interoperability lab and an
  offline CA custody/migration checklist. No active CA or production trust is
  replaced by this tooling.

- Resolve Payments entitlements by immutable Authentik subject, never a local
  numeric user ID. Add signed, idempotent invalidation notifications and reject
  billing failures as entitlements. Expiry returns to the existing free plan;
  reconcile surplus WireGuard sessions through durable disconnect operations.
  Document provider-local free-registration claims without granting admin roles.

- Adopt PostgreSQL 19 as the only supported Control datastore. The principal
  renderer uses a new `midorivpn-postgres-data-v19` volume, CI and migration
  tests run on PostgreSQL 19.0, and no in-place PostgreSQL 18 data upgrade is
  provided. The PgBouncer image keeps Alpine 3.24's PostgreSQL 18 client, used
  only for its `pg_isready` health probe, until a stable 19 client is packaged.
- The public ingress template sets MIME/referrer protections and conditional
  HTTPS-only HSTS without including unrelated subdomains; static Control CSP
  remains separate so OAuth callback scripts retain their own policy.
- Add an idempotent operator command for initial Core activation and binding,
  guarded by enrollment, observed/desired state and the existing placement
  authority in one serializable transaction; include it in deployment bundles.
- Honor the configured device quota without a payment URL, preserving the
  existing five-device default for zero. Keep subscription limits when billing
  is configured. Correct the logout revocation URL and allow PATCH preflights.
- Run Core CI against PostgreSQL 18 and Redis, rejecting skipped repository or
  Control integration tests; update Staticcheck and containerized gate tooling.
- Deployment bundles now write their external checksum against the archive
  basename, so verification survives GitHub Actions' flat artifact-download
  layout before any SSH or host mutation.
- Deployment bundle generation now requires its secret scanner explicitly and
  fails closed on scan errors, including minimal GitHub-hosted runners without
  Ripgrep.
- Added a single production deployment runbook covering private candidate
  inputs, the protected public deployment gate, principal/regional installation,
  the rootless/rootful boundary, partial environment updates, upgrades,
  rollback, disaster recovery, credential rotation, private observability and
  the explicit single-principal availability limit of 2.0.0.
- Made protected deployment composition profile-aware so regional nodes never
  receive `CONTROL_IMAGE`, required an explicit profile, and removed transient
  secret-bearing patch/render copies after application or rollback.
- Replaced manual per-repository OCI publication with coordinated annotated-tag
  CI/CD. Control and Core now prove reproducible builds, remain private in GHCR,
  are scanned/attested/signed by digest, and feed a checksum-closed secret-free
  host bundle into a separately approved deployment gate that patches only
  classified `.env` keys and performs backup/isolated-restore plus rollback.
- Applied the same `rewrite-timestamp` exporter contract to the registry push
  as both clean OCI builds, so the published manifest must be byte-identical
  before privacy, scanning, attestations and signing can proceed.
- Added the canonical openSUSE deployment toolkit: allowlisted atomic `.env`
  updates, immutable digest-only principal/regional Quadlets, isolated service
  credentials, rootless MASQUE port translation, exact firewalld/Nginx ingress,
  checksum-closed installation, strict public edge probes and configuration
  rollback without automatic database restoration.
- Added a per-user Dashboard summary endpoint backed by stable device identity,
  preserved historical traffic and a bounded recent-session query. Optional
  global infrastructure totals are returned only to administrators, and the
  new user/session access path is covered by a PostgreSQL index migration.
- Added bounded central HTTP discovery for operational regional nodes plus
  fleet metrics, alerts and dashboard panels for heartbeat, desired/observed
  drift, version compatibility, signature/replay failures, capacity and pending
  operations. Stale active nodes remain scrape targets so outages stay visible.
- Added jittered 30-second desired-state polling, persisted desired/observed
  revision reporting, runtime WireGuard endpoint selection and admission
  capacity enforced under the same lock as local bundle activation. Desired
  transport intent never creates an observed certification claim.
- Added migration 18 and the operational node enrollment/heartbeat plane.
  Control binds one unique public key to each node, preserves token audit state,
  ingests bounded observed health every 30 seconds and never treats an
  unverified transport or unevaluated Core version as eligible.
- Added the migration 17 multicluster persistence model for clusters, Core
  nodes, hashed one-use enrollment tokens, desired revisions, observed history
  and one-to-one server bindings. New nodes fail closed for placement until
  lifecycle, freshness, version, revision, capacity and certified transport
  state all agree; historical unbound servers carry an explicit temporary
  migration exception.
- Made the unified Podman runner resolve nested or sibling component checkouts,
  preserve their container workdirs and caches, and reject unrelated working
  directories before invoking a toolchain. A container-free shell test covers
  both layouts and aggregate audit paths.
- Consolidated that layout resolver with the four-repository release manifest.
  Nested and sibling checkouts now produce the same canonical evidence, while
  missing repositories, mixed branch states, version drift and dirty trees
  remain fail-closed.
- Removed the one-time pre-Ed25519 environment migration, which could overwrite
  the current OAuth redirect set and depended on a mutable remote builder. The
  debt gate now rejects any return of the retired shared Core token contract.
- Removed the abandoned Tauri/Rust and non-Linux Desktop targets, their
  toolchain runner and audit exceptions. The Linux RPM now consumes its icons
  and PolicyKit files exclusively from neutral packaging paths.
- Defined the central Control and independent regional Core architecture,
  including trust and secret boundaries, signed desired-state requirements,
  failure isolation, observability, rollout/rollback and the regional
  production acceptance gate. The document distinguishes deployed behavior
  from cluster lifecycle, heartbeat and fleet-revocation work that remains.
- Added tag-driven private OCI candidate workflows that require coordinated
  annotated semantic tags, keep every package private, and create and verify
  keyless Cosign SLSA/SPDX attestations plus a signature by digest. Production
  remains gated independently in the public repository.
- Added a non-publishing release evidence gate with immutable GitHub Actions,
  a four-repository commit manifest, reproducible OCI inputs, SPDX output and
  checksums. Registry upload and signing remain a separately approved stage.
- Defined the 2.0.0 release supply-chain contract for OCI images, the Linux
  RPM and browser-store packages, including immutable build inputs, SPDX SBOMs,
  provenance, existing RPM trust, keyless OCI identity and store-signing gates.
- Added private, digest-pinned Prometheus 3.14 and Grafana 13.2 Quadlets with
  loopback-only administration, dedicated mTLS scrape paths, 18 operational
  alerts and rollback-protected deployment. The dashboard now
  covers HTTP and provisioning percentiles, database state, transport health,
  peer capacity and aggregate traffic without user, address or destination
  labels.
- Added a pinned PgBouncer 1.25.2 rootless image and wired principal script and Quadlet deployments through transaction pooling with SCRAM-SHA-256, a read-only container, runtime-only credentials and a health-gated Core dependency.
- Replaced the legacy backup and chaos helpers with fail-fast, environment-neutral staging tests. Backup validation restores into an isolated database and compares critical tables; network chaos applies bounded netem loss, verifies private metrics and probes, and always restores the original qdisc.
- Pinned the Core builder, Alpine runtime and rootless analysis tools to exact supported versions and image digests. Staticcheck and govulncheck no longer resolve mutable `latest` releases during a rebuild.
- Added rootless Podman development images for Go, Control and Desktop workflows.
- Added immutable migrations through version 18, including billing/quotas, transport health, unique active peer addresses, Ed25519 identities, removal of retired transport columns, revocable per-device client certificates, persistent device identity, durable peer operations, safe administrative draining, encrypted PSKs, the multicluster state model, enrolled Core-node identities and the missing Mesh exit-node protocol/capability fields.
- Added migrations 13–14 and a durable PostgreSQL lifecycle for WireGuard connect
  and replacement operations. Quota and capacity are revalidated under locks,
  retries reuse the exact completed session, ambiguous failures remain
  recoverable, and the exact previous Core owner is captured before replacement
  so cleanup cannot target a later operation, including for legacy peers.
- Added fail-closed peer reconciliation at startup and every 60 seconds. It
  recovers stalled idempotent operations, keeps replacements durable until
  exact prior-owner cleanup succeeds, repairs missing sessions and counters in
  one transaction, removes observed orphans conditionally and exports bounded
  divergence, cleanup, pending-operation and observation-error metrics.
- Deployment scripts reject default credentials and publish proxy upstream only on loopback.
- Added reversible Quadlet configuration for MASQUE, Redis 8.10.1 migration with volume export, PostgreSQL 18 migration-chain tests, Certbot reload hook and Redis persistence sysctl.
- Updated CI to Go 1.27, Node 24/npm 12 and current stable action majors; Linux releases are signed RPMs built entirely with rootless Podman.
- Added a validated Quadlet helper that pins locally built images to `Pull=never`, avoiding an accidental registry pull during a controlled staging restart.
- Added explicit principal (Control plus local Core) and regional Core deployment
  profiles. Regional nodes omit the business database, Authentik, Control SPA
  and private Control/CA signing keys and accept only Ed25519-signed management.
- Added rootful system Quadlets for OpenVPN 2.7.5/DCO and strongSwan 6.0.7/XFRM
  after their kernel data planes failed in user namespaces. Both use host
  networking, minimal capabilities, read-only filesystems, private runtime
  tmpfs mounts and atomic health files; hardened host units remain fallbacks.
- Normalize Core's DER client CRL to verified PEM in both OpenVPN and strongSwan gateways before atomic activation.
- Route the public device CA and DER CRL through Nginx before the SPA fallback, and document the persistent SELinux label required for a rootless Core to read host gateway health.
- Added a hardened host OpenVPN fallback for kernels where the rootful DCO
  probe fails. Its verifier publishes fresh atomic health through the same
  read-only runtime boundary used by IKEv2.

### Mesh

- Restored authenticated creation, invitation rotation and joining of named Mesh networks, with ownership, capacity and expiry checks.
- Auto-Mesh treats Geo-IP as optional discovery metadata: trusted client-origin parsing remains strict, but an unavailable provider now creates a neutral `[Global]` session (`ZZ`) instead of blocking encrypted Mesh activation. A later activation refreshes the real country when lookup recovers.
- Added the forward-and-backward-tested migration for `proxy_scheme`, TCP and UDP capabilities in Mesh members and user exit-node selections, eliminating registration failures on upgraded databases.

### API contract

- Made Core WireGuard provisioning idempotent through mandatory operation UUIDs,
  durable node-local ownership, conditional removal and explicit conflict or
  unavailable-state responses. Peer keys and PSKs now require canonical 32-byte
  base64, keepalive is bounded, and address pools preserve their configured
  prefix while rejecting ranges larger than 65,536 addresses.
- Added user device list, alias, revocation and paginated session-history
  endpoints. The primary connection list now returns active sessions only;
  revocation preserves audit history, invalidates recoverable material and
  fails explicitly when Core cleanup has not converged.
- Connection and certificate enrollment now accept a structured device
  identity while retaining deprecated `device_name` compatibility. Connection
  responses, peers and certificates expose `device_id`; quotas count devices
  with active sessions and no longer infer client type from names.
- Added a versioned OpenAPI 3.1 contract and a bidirectional router coverage
  test so method or path drift fails the Go test suite.
- Standardized JSON failures with stable machine-readable codes, including JWT,
  WSS and OAuth provider failures. Arbitrary Authentik error bodies and request
  identifiers are no longer forwarded to clients or written to application
  logs.
- Made `/api/v1/control/mesh` the exact canonical list/create path and changed
  exit-node deregistration to identify the mesh in the URL instead of requiring
  a body on `DELETE`.
- Removed the permanently unimplemented Apple mobileconfig route. Native IKEv2
  remains available through per-device certificate enrollment and the Desktop
  client, without publishing a plausible but unusable profile.
- Connection listings can no longer serialize WireGuard preshared keys.
  Authorized one-time configuration, text and QR responses are explicitly
  marked sensitive and sent with `Cache-Control: no-store`.
- Control, Desktop and browser-extension consumers now preserve stable API
  error codes instead of reducing failures to prose. Their connection-list
  types also match the secret-free OpenAPI summary contract.

### Transport contracts

- Added the normalized `vpn_server_transports` schema. Server capabilities carry enabled state, priority, health state, check timestamp and protocol metadata; the retired proxy/WSS server columns are removed after a guarded migration.
- Added validated, atomic transport configuration in the administrator API and Control panel. Operators configure WireGuard, WSS, MASQUE, OpenVPN, IKEv2 and proxy endpoints in one contract; gateway health remains `unknown` until a real probe reports it.
- Added short-lived `vpn-tunnel` credentials bound to a user, active device and server; the credential endpoint does not expose an unfinished transport.
- Added authenticated UDP↔WSS and RFC 9298 HTTP/3 CONNECT-UDP MASQUE gateways with server binding, connection limits and race-tested end-to-end relay tests.
- Smart transport selection now measures real WireGuard handshakes and falls back by health and priority across WireGuard, WSS and MASQUE.
- Health-gated capabilities prevent an enabled but unreachable gateway from being advertised. OpenVPN health now requires its private management socket, live interface and an explicit DCO initialization marker; new host deployments use a fixed, fresh status file while arbitrary paths and health URLs are rejected.
- IKEv2 health requires a live VICI daemon and the expected connection. A root-owned worker atomically refreshes a fixed status file every five seconds; Core rejects stale, unsafe or malformed state from its read-only mount, and the capability remains hidden until separately certified.
- Device-certificate enrollment validity metadata now uses the exact second precision signed into X.509, preventing native clients from rejecting a correctly issued certificate because JSON retained fractional seconds.
- Added a non-overwriting PKI bootstrap for a P-256 device CA and DNS-bound server-auth gateway certificate. The gateway never mounts the CA signing key.
- Removed inactive simulated drivers and implicit ports; OpenVPN and IKEv2 now use real native clients and cannot report a connection before completing their authenticated handshakes.
