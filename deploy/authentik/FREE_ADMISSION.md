# MidoriVPN free admission

Status: applied on 2026-12-04 after the successful Payments UUID login test.
Preparation/apply artifacts were committed and pushed in `01d387e`.

Scope: only the `midori-vpn` application and its dedicated OAuth provider.
This does not activate Core, VPN traffic, billing or any other application's
registration/admission rules.

## Verified application

- The installed Authentik policy engine and mapping evaluator passed the
  rollback-only integration run and the transactional apply checks.
- Independent before/after snapshots confirmed exactly one application
  binding change and one provider profile-mapping replacement.
- All provider scalar settings, unrelated provider mappings/application
  bindings, application fields, existing shared scope mappings and real user
  group memberships were unchanged.
- A fresh encrypted Authentik backup was restored in an isolated PostgreSQL 18
  container. A checksummed/decrypt-verified copy is on the operator workstation,
  with the recovery key separately protected. The restore container was removed.
- Authentik discovery and Payments returned HTTP 200; VPN auth-config remained
  intentionally inactive with HTTP 503.
- The per-change snapshot and raw execution log are private, outside Git.
  Interactive VPN login/enrollment and real VPN traffic are **not yet tested**.

## Intended behavior

- An authenticated, active Astian account can pass VPN application admission
  without being a real member of `vpn-users`.
- A provider-scoped `profile` mapping adds virtual `vpn-users` admission once.
  It preserves existing group claims and does not invent `vpn-admins`.
- Anonymous/inactive users are denied; no real group membership is changed.
- Existing administrator authorization is not broadened. Billing does not
  grant administrator roles, and paid expiry does not remove free admission.
- Client ID/type, UUID subject mode, issuers, signing keys, callbacks and
  non-profile scopes remain unchanged.

## Preparation and application

1. Revalidate the selected application/provider and its exact group binding.
   Back up Authentik encrypted and verify an actual isolated restore.
2. Stage `vpn-profile.expression` and `vpn-admission.expression` as those exact
   filenames under `/tmp` in `accounts-server`. Do not edit the shared default
   profile mapping: it is used by other applications.
3. Feed `enable-free-admission.py` to the installed `ak shell` without the apply
   variable. It creates the provider-scoped profile and expression policy in
   one transaction, checks the real policy/mapping evaluators, then rolls back.
   It first reproduces denial of an active nonmember, then verifies admission,
   rejection of inactive/anonymous users and no new administrator claim.
4. Commit/push the reviewed artifacts before applying. Explicitly set
   `VPN_FREE_ADMISSION_APPLY=1` for the separately authorized execution.
5. Keep the `VPN_FREE_SNAPSHOT` metadata in a private 0600 file. Re-read the
   application binding and scopes, compare unrelated providers/bindings and
   real group memberships, and verify normal Authentik/Payments availability.
6. The script is intentionally not a blind idempotent reconciler: changed
   preconditions or existing named objects cause rejection. Investigate rather
   than overwriting existing configuration.

The old group binding is updated in place to use the new active-account policy;
its enabled/order/negation/failure settings are not relaxed. Exactly one profile
mapping is replaced on this provider, without changing the shared mapping.

## Reviewed rollback

Using the private snapshot, first verify the binding still references
`new_policy` with no group, and the provider still has exactly the original
mapping IDs minus `old_profile` plus `new_profile`. In a transaction, restore
that binding's original `old_group`, clear its policy, remove `new_profile`
from this provider and reattach the existing `old_profile`.

Do not delete a policy/mapping if another binding/provider now references it.
Do not restore the whole Authentik database to undo these scoped settings:
that could erase unrelated logins, registrations or identity changes.

## Acceptance boundary

Policy/mapping evaluator checks do not constitute a successful new-user
enrollment, interactive VPN PKCE login or real VPN connection. Those tests
remain gated on the separately approved Core deployment. Existing global
Authentik enrollment flows and other applications are not changed here.
