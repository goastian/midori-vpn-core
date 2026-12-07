# Staged production login configuration

## Step 1: prepare, do not activate

Keep the principal's OIDC fragment outside Git:

```text
~/.local/share/astian/midori-vpn/deploy/principal-auth.env
```

Use a private directory (0700) and a regular file (0600). Do not overwrite an
existing fragment without reviewing it. This is **not a complete deployment
environment**: merge it into the reviewed principal configuration only during
the separately approved activation step. Do not source it globally or install
it as the regional environment; the regional does not need the central login
configuration.

The fragment contains these keys only:

```text
PUBLIC_BASE_URL
CORS_ALLOWED_ORIGINS
AUTHENTIK_ISSUER
AUTHENTIK_CLIENT_ID
AUTHENTIK_CLIENT_SECRET
AUTHENTIK_JWKS_URL
AUTHENTIK_INTROSPECTION_URL
CONTROL_OAUTH_REDIRECT_URI
OAUTH_ALLOWED_REDIRECT_URIS
EXTENSION_CALLBACK_PATH
```

Populate public values from the approved production provider and OIDC discovery,
not the legacy development provider. The client is public with PKCE/S256:
`AUTHENTIK_CLIENT_SECRET` remains empty. Do not copy a confidential Payments
client's credentials or put any secret into the static web/browser bundle.

### Important naming distinction

In the current Core code, `AUTHENTIK_ISSUER` is the **application URL** used to
derive app-specific JWKS/logout URLs. `AuthentikTokenIssuer()` derives the
global token issuer from its origin. The application's discovery document must
agree with those derived endpoints and the actual token issuer.

Use an explicit discovery-advertised JWKS and introspection URL. Do not replace
the Core application URL with the global issuer solely because the environment
variable is named `ISSUER`. Desktop has its own configuration semantics and
uses the actual token issuer.

### Acceptance checks for this step

- Read only the selected provider's public client ID/type, issuer mode and
  redirects; do not export its client secret or modify Authentik.
- Verify discovery issuer, authorization/token endpoints, app-specific JWKS,
  introspection and logout URLs, plus advertised S256 support.
- Match all three exact, strict redirects: hosted SPA, hosted extension callback
  and the registered native loopback callback. Do not add wildcard redirects.
- Keep the first-party CORS origin exact; do not add `*` or trust arbitrary
  extension origins to bypass browser registration.
- Confirm directory/file permissions, no unexpected keys, no client secret,
  and no changes to existing local development `.env` files.
- This verifies configuration coherence, **not a successful interactive login**.
  The inactive backend's auth-config endpoint still returns 503 until activation.

## Next steps require separate work

The [identity audit and approved UUID cutover](IDENTITY_MIGRATION.md)
documents step 2, including its applied status and confirmed Payments login.
Its per-user mapping remains private.

1. Reconcile the mutable/different subject modes in VPN and Payments, including
   an audited migration plan before changing identifiers for existing accounts.
2. Enable free admission only for the VPN application: review its access group
   binding as well as `vpn-profile.expression`. Adding a virtual token group
   alone does not bypass an application policy that requires real membership.
3. Apply reviewed runtime configuration and extension production settings.
   Current web Control fetches `/api/v1/auth/config`; legacy local `VITE_*`
   files are not its production identity source.
4. Test real web/Desktop/extension logins, refresh/logout, free registration,
   paid eligibility and return-to-free behavior. Never grant `vpn-admins`
   through registration or billing.
