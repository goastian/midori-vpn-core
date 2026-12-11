# Free registration and paid-plan lifecycle

Registration grants the free plan. Paid expiry returns to free, not an account
ban, device deletion or administrator grant. Deployment/configuration is still
an explicit operator action; these source changes do not activate the service.

## Identity and registration

Use the same immutable Authentik subject in Payments and VPN. Verify a real
user's `sub` across both OAuth providers before rollout: provider-specific
hashed subjects need an explicit identity migration, not email matching or
conversion to an integer.

For the VPN OAuth provider only, create a new OAuth scope mapping with scope
`profile` and expression `deploy/authentik/vpn-profile.expression`. Replace
that provider's existing profile mapping with this one; do not edit the shared
default mapping or attach both profile mappings. Preserve its other scopes,
signing key, audience, application policies and exact redirect URIs.

This mapping adds `vpn-users` to tokens for active authenticated users of that
provider without writing global memberships. Existing Authentik registration
and application access policies still apply. It never invents `vpn-admins`.
Use Authentik's expression preview and validate real JWTs from web, extension
and Desktop before rollout. Existing sessions need a token refresh/new login.
The isolated expression checks run with:

```sh
python3 deploy/authentik/test_profile.py
```

Core still requires `vpn-users`, the VPN audience and a valid signed token.
Payments is not required to contain a customer before their first free login.

## Service configuration

Deploy the Payments identity endpoint before upgrading Core:

`GET /api/internal/v1/identities/authentik/entitlements?subject=...&service_slug=midori-vpn`

It accepts only the active `midori-vpn` service's internal API credential.
Unknown customers return an empty entitlement array with the requested subject.
Other errors and malformed/mismatched responses are not a grant of free access.

Configure the Payments service `midori-vpn`:

- `internal_api_key`: Core's `ASTIAN_PAYMENT_INTERNAL_TOKEN`.
- `api_key`: a separate random secret of at least 32 characters, equal to
  Core's `ASTIAN_PAYMENT_WEBHOOK_SECRET`.
- `api_base_url`: the approved Core HTTPS origin.
- Both provisioning and deprovisioning endpoints:
  `/api/v1/billing/notifications`.

Set Core's `ASTIAN_PAYMENT_URL` to the Payments HTTPS origin. Keep both keys
private; do not use `APP_KEY`, place keys in client bundles, or reuse the OIDC
client identifier as a secret. Notification payloads contain no license/API
credentials. Other services retain their existing provisioning protocol.

Payments signs the exact request body, fresh Unix timestamp and stable event
UUID. Retries preserve the UUID/body but generate a fresh timestamp/signature.
Core rejects missing signatures, tampering and timestamps outside five minutes.
Duplicate/reordered valid hints are intentionally idempotent: they invalidate
the cache and read the current authoritative state, never replay the plan in
the event. A notification before first VPN login is acknowledged without
creating a user; JIT login resolves the current plan later.

Payments' `provisioning:retry` is scheduled every minute. Verify the host
scheduler and the provisioning queue worker are actually running; source
scheduling is not evidence of delivery.

## Expiry, limits and failure behavior

Payments remains authoritative for paid eligibility, financial suspension and
paid-through dates. A cancellation still in its paid-through period is not an
immediate cutoff. Empty entitlements, inactive subscriptions and elapsed
`ends_at` select free. Entries for another service cannot grant VPN benefits.

The billing-backed free plan includes one concurrent device. The browser proxy
uses the allowance configured in Control. Deployments without Payments use
`MAX_DEVICES_PER_USER` for device admission.

Cached entitlements live at most 15 minutes and never past a supplied paid-through
timestamp. The `billing:v2:entitlements:` namespace deliberately ignores entries
created by the historical numeric-ID lookup/error fallback. A one-minute reconciliation pass covers users with active WireGuard
sessions. On downgrade it retains the oldest connected devices, breaking ties by
peer UUID, and disconnects surplus sessions through durable peer operations.
It does not revoke device identities or erase the account. Pending removals
remain owned by the existing reconciler; they are not falsely declared complete.
Missed notifications can delay detection up to the cache lifetime plus one pass
(and failed node cleanup can take longer).

Payments failures do not manufacture free entitlements. New quota/connection
requests return 503 when no usable cached state exists. Billing outages alone
do not disconnect live tunnels. Recovery retries the authoritative lookup.
Existing scoped proxy/tunnel credentials keep their existing lifetime and
revocation semantics; this change does not claim immediate financial revocation
of all established proxy connections.

## Browser proxy plans and promotions

Under **Administration → Proxy plans**, an administrator can change the
monthly allowance for free accounts. Migration 25 sets the initial allowance
to 2 GB. All browser proxy gateways charge the same account balance through
the principal's protected management API. The balance renews at the start of
each calendar month in UTC. Traffic charged by the proxy includes both
directions. A failed delivery can still count when the proxy charged the
bytes before the connection failed.

Administrators can schedule an additional allowance or an unlimited promotion
for all free users. The same options appear under **Proxy rewards** for each
account. An individual reward defaults to 24 hours of unlimited browsing and
can start immediately or on a scheduled date. Overlapping data bonuses add
together. Unlimited promotions pause consumption for their active duration.
Revoking or ending a promotion reapplies the remaining benefits and current
monthly allowance. Control records changes in the administrative audit log.

Both gateway profiles need `PROXY_DEVICE_ACCESS_REQUIRED` with a protected
node connection. Render the management sidecars with `POST /api/v1/node/proxy-data`
and update the regional gateway build before the principal starts issuing the
new metered credentials. Apply migrations 24 and 25 on the principal. Use
Astian Payments checkout to subscribe. Control continues to read paid
entitlements from the linked Authentik account.

## Acceptance before enabling

On the principal, `ASTIAN_PAYMENT_ORIGIN_IP` optionally adds a fixed address
for `payments.astian.org` to the application's pod hosts file.
Keep `ASTIAN_PAYMENT_URL=https://payments.astian.org`: native HTTPS preserves
Host/SNI and normal CA/SAN verification while avoiding the CDN's browser
challenge for this server-to-server request. No global host resolver,
Cloudflare policy or other service hostname is changed. The renderer rejects
invalid origin addresses, other URL hostnames and regional profiles. Before
activation, verify that lookup returns `200` and that missing or wrong-purpose
credentials return `401` and `403`, respectively.

The production handoff first requires exactly one active Payments service
with slug `midori-vpn`, a distinct lookup credential (`internal_api_key`) and
notification-signing credential (`api_key`). Never substitute another
service's secrets or reuse OIDC/Stripe credentials.

`deploy/host/export-payment-vpn-secrets.php` is a read-only handoff helper,
run only inside the existing Payments container. Audit mode
`MVPN_SECRET_EXPORT_AUDIT=1` prints safe status/service metadata, never keys.
Its lookup runs in an explicitly read-only PostgreSQL transaction and rolls
back. Normal mode produces a secret environment fragment on stdout: direct
that stream only into protected/encrypted administrative transfer, never
chat, terminal output or logs. The helper refuses interactive stdout,
missing/inactive/duplicate services, missing or equal secrets and unsafe
environment-value characters. It never creates or rotates credentials.

The read-only inspection on 2026-12-06 found no `midori-vpn` service (and no
VPN/Midori-like service slug) in the container serving `payments.astian.org`;
the deployed notification implementation matched the reviewed source.
This contradicts the earlier preparation assumption that an existing VPN
credential pair could simply be transferred. Service registration requires
explicit operator approval before changing Payments. It must not silently
create a paid catalog, alter prices/subscriptions/invoices/users, or imply
that end-to-end billing acceptance has passed.

The operator subsequently approved **only** creating the technical service
and its distinct credential pair, without catalog, pricing, subscriptions,
invoices, users or provider changes. The one-off CLI
`register-payment-vpn-service.php` defaults to dry-run, requires explicit apply
confirmation plus the checksum receipt of an independently restored encrypted
database backup, and targets only PostgreSQL `paydb`. Its shared registration
function uses a transaction and a scoped advisory lock; it refuses any existing
VPN/Midori-like service, creates just one `Service` row and verifies encrypted
credential round-trip. It never prints keys. A partial handoff is not permission
to repeat or rotate the registration.

`PaymentVpnRegistrationTest.php` is executed using the existing Payments
application's PHPUnit configuration (mount the Core operations directory
read-only). `verify-payment-vpn-restore.php` additionally targets only a local
loopback `paydb_restore`, rehearses the operation against a real decrypted
snapshot and checks hashes of every non-service table. The production rehearsal
on 2026-12-06 restored ten users and kept 51 other tables identical, including
financial/account/permission state. The database and its required application
encryption key are backed up encrypted off-server; no CA key is involved.

The registration/billing suites passed 26 tests and 142 assertions. The broader
unchanged Payments suite still has baseline authentication/example/profile
failures and a separate catalog/tooling failure; this operation does not mark
that suite green or alter those routes/tests. No Payments web container rebuild,
restart, maintenance mode or financial/provider call is needed for this CLI.

Test a real new free user, a confirmed paid invoice, duplicate/reordered
notifications, upgrade, cancellation at period end, expiry back to free,
refund/suspension, Payments outage/recovery and missed-event repair. Verify
excess WireGuard removal on the real node, not only Control database state.
Neither payment nor registration may grant `vpn-admins`.
