# Step 2: shared identity audit and proposed migration

Status: **approved UUID cutover applied on 2026-12-04**; the operator confirmed
successful interactive login after cutover. The proposal below is retained as the
audit trail, not authorization for future migrations or VPN activation.

## Applied cutover

- Hardened Payments callback was deployed and its legacy-subject interactive
  login was confirmed before changing identity bindings.
- Encrypted Payments and Authentik dumps were restored successfully into an
  isolated PostgreSQL 18 container. Checksummed encrypted copies and a separately
  protected recovery key were also verified on the operator's workstation.
- All 10 previously approved mappings were freshly revalidated. Payments'
  guarded command passed dry run, apply and exact-binding recovery tests against
  the restored PostgreSQL database before its production dry run.
- During a brief Payments maintenance window, all 10 `authentik_id` bindings
  were changed to the verified UUIDs. The command checked that every other
  user field remained unchanged; local primary/foreign keys were preserved.
- Only `payment` and `midori-vpn` changed to `user_uuid`. Provider field and
  mapping fingerprints confirmed that their other settings and all unrelated
  provider settings were preserved.
- Revocation affected 51 unrevoked MidoriVPN refresh tokens; the two providers
  had no unrevoked access-token or authorization-code records at cutover.
  Fresh readback confirmed zero unrevoked token/code rows for those providers.
- Orders, subscriptions, invoices, payments and outbox contents were compared
  with the restored pre-cutover backup and were unchanged.
- Payments was reopened: container healthy, public homepage 200 and OIDC
  redirect 302. VPN auth-config remains deliberately inactive with 503.
- The isolated restore container and the mapping copy inside Payments were
  removed. Private backup/mapping artifacts remain outside Git.

After the operator's successful login report, a read-only Payments check
confirmed the same 10 local account IDs and all 10 approved UUID bindings,
with no new or duplicate accounts; the container remained healthy. This
confirms the Payments login, not an end-to-end VPN login or billing acceptance.

Do not
consider offline legacy-subject JWTs revoked merely because token rows were
revoked, and do not activate VPN without checking its token-expiry/identity
gates. Free admission, billing acceptance and other deployment gates remain
separate work.

## Observed state — 2026-12-04

Read-only PostgreSQL transactions were used for the production audits.
Per-user results remain in the operator's private directory, not this repository:

```text
~/.local/share/astian/midori-vpn/deploy/identity-audit-20261204/
```

Directories are 0700 and files 0600. The proposed mapping contains local user
IDs, old-subject hashes and candidate Authentik UUIDs. This is **pseudonymous,
not anonymous** personal data: never paste it into chat, logs, issues or Git.
It is a proposal, not an authoritative input to apply without fresh validation.

Findings:

- Payments has 10 users, all with nonempty `authentik_id` equal to their stored
  email. Each resolves by exact legacy subject to one active Authentik account,
  with 10 distinct UUIDs; no missing or ambiguous matches were found.
- For 8 of those accounts, the username differs from the current Payments
  subject. The current VPN username subject therefore cannot be assumed to
  resolve to the same Payments identity.
- This Payments database currently has no subscriptions, invoices or payments.
  This is not evidence about an external processor or any historical VPN DB.
- There are 31 undelivered `order.created` outbox events. Their payloads have
  no explicit Authentik-subject fields; the producer uses order ID/number/
  total/currency. Preserve those orders/events; do not drain or delete unrelated
  work to migrate login identity.
- The live `users.authentik_id` unique constraint and `users.id` primary key
  were verified; 21 referencing foreign keys were inventoried privately.
- The deployed Payments provider/controller source matches the reviewed source.
  Socialite uses userinfo `sub` as the identity. Its callback currently searches
  by subject **or email**, then overwrites `authentik_id`.

The audits used separate read-only snapshots, not an atomic cross-database
snapshot. Repeat them immediately before any eventual write.

## Proposed canonical identifier

Use Authentik's existing `User.uuid`, through subject mode **`user_uuid`**, for
the dedicated `payment` and `midori-vpn` providers.
The installed Authentik supports that mode; its actual subject implementation
returns `str(user.uuid)`, independent of provider issuer mode, username or email.
Do not generate replacement UUIDs in Payments or change Authentik users' UUIDs.

| Field | Intended role |
| --- | --- |
| Authentik `User.uuid` / new OIDC `sub` | Shared stable external identity |
| Payments `users.id` | Existing local primary key; do not change |
| Payments `users.authentik_id` | Update in place to the verified external UUID |
| VPN `users.id` | Separate local UUID primary key; preserve if data exists |
| VPN `users.authentik_uid` | Same external UUID in fresh authenticated provisioning |

Retain the current provider separation:

- `payment`: confidential client, existing per-provider issuer, redirects and
  server-side secret.
- `midori-vpn`: public PKCE client, existing global token issuer and redirects.
- Do not alter client IDs, signing/encryption keys, flows, groups or other
  applications. In particular, leave the development provider unchanged.
- VPN transport PKI and Authentik token-signing keys are unrelated.

## First implementation gate: harden Payments' callback

Do this **before changing subject modes**, with tests on the actual callback:

1. Require a nonempty trusted provider subject and resolve existing accounts by
   exact subject. Do not treat email as proof of ownership or silently bind an
   unknown subject to an already-linked account.
2. If an unknown subject collides with an existing email, reject automatic
   linking and require a separately verified account-link/recovery process.
   Never overwrite another account's Authentik binding on that basis.
3. Preserve existing successful logins by their exact legacy subject before
   cutover, and exact UUID subject after cutover. Do not add a permissive
   email/username alias fallback to make migration appear successful.
4. Tests must cover unchanged known-subject login, known UUID login, empty
   subject, email collision/different subject, uniqueness conflicts, and new
   account creation according to the existing approved registration policy.
   Do not change admin or financial permissions as part of this correction.

The current email fallback is not a safe migration mechanism: it could rewrite
the binding opportunistically and leave billing identity dependent on whether
the user has logged into Payments since the provider change.

## Proposed cutover, after explicit approval

1. Obtain verified recoverable backups for Payments and the selected Authentik
   provider settings/identity mapping. Keep credentials and per-user data private.
   Do not stop, snapshot or change Nextcloud or the host container runtime.
2. Deploy the tested callback correction. Revalidate every exact mapping,
   account activity, uniqueness and source value against live data. Stop on
   missing, ambiguous, changed or newly created accounts; never fuzzy-match.
3. Establish a short, controlled login-cutover window for these two clients
   only. Account for already-started OAuth flows and refresh/access tokens.
   Provider changes and Payments updates span separate databases and are **not
   one atomic transaction**.
4. Lock the reviewed Payments user rows in a transaction, verify their expected
   old subjects, then update only `authentik_id` in place to the verified UUIDs.
   Preserve all local primary/foreign keys, Stripe references, orders,
   subscriptions, invoices, balances, admin flags and outbox history.
5. Change only the two selected providers' `sub_mode` to `user_uuid`. Verify
   both actually issue the same subject for the same test account. Keep client
   types, issuers, secrets, callbacks and signing keys unchanged.
6. Handle/expire old tokens and outstanding flows for the selected providers,
   not unrelated applications. A legacy-subject token must not recreate an old
   VPN identity after activation. Keep VPN inactive during this window; do not
   rely on an untested assumption about refresh-token claim recomputation.
7. Verify existing Payments users still have the same local IDs and permissions,
   fresh VPN tokens use the matching UUID, and the internal entitlements lookup
   resolves that exact subject. A payment failure or account mismatch must not
   be converted into a fabricated free entitlement.
8. Compare business row counts/relationships and verify no duplicates or
   unintended financial changes. Registration/free admission remains the
   separately reviewed next step.

## Rollback boundary

Keep an explicit old/new mapping and the two original provider modes. A rollback
restores only reviewed identity bindings/settings with concurrency checks and
token handling; it must not restore the whole live Payments database and erase
new orders or financial events. New accounts or changes after cutover require
fresh reconciliation before rollback. Do not claim an unattended, indefinitely
safe rollback from a stale snapshot.

The initial audit did not change production. The separately approved execution
is recorded in “Applied cutover” above.
