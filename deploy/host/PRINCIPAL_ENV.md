# Principal production environment preparation

This step stages settings; it does **not** install an activatable environment.
The full profile still needs management/observability identities, reviewed
network/transport limits, dependency image pins, billing and recovery gates.
Do not use test fixtures or insecure defaults to satisfy missing requirements.

## Host-local staging

`prepare-principal-env.py` accepts only the exact reviewed OIDC fragment
(regular file, mode 0600). Run as the dedicated `midorivpn` account on the
principal. The parent directory must already be private (0700).

```sh
python3 -B prepare-principal-env.py \
  --auth-fragment principal-auth.env \
  --output-dir /opt/midorivpn/.config/midorivpn/preparation/principal-example
```

It uses the existing local OpenSSL tooling container without networking,
capabilities or mounts to generate a fresh Ed25519 identity **on that host**.
It derives the public key and stores the supported 32-byte private seed in the
staged environment. No endpoint/PQ/CA private key is read, copied or reused.

The output contains:

- `principal.env.staged` (0600): reviewed OIDC/application settings, principal
  and overlay identity, rc.11 image tags, independent database-role passwords,
  Redis password, Control signing identity and data-encryption key.
- `readiness.json` (0600): verified rc.11 digest references and explicit
  unresolved gate categories, without secret values.

The script refuses existing destinations, emits no secrets to stdout and
does not create databases, accounts, networks, volumes, units or listeners.
Local database/role names are reserved only in this unused file; no role is
created in an existing PostgreSQL instance. Host/service PKI, Payments secrets
and legacy database credentials are not imported.

The signing identity is distinct from the enrolled Core node identity.
Its public key is staged for principal self-management and transport-token
verification, not as a substitute for regional enrollment/authorization.
The Redis loopback endpoint is intended **inside the future isolated pod**,
never the existing host's Redis listener.

## Completing the environment

Use `readiness.json` as a checklist. Verify pinned image digests against release
evidence before pulling. Keep application-secret recovery separate from the
environment and test it before activation; staged unused keys have not yet
encrypted application data.

Do not set a PQ management certificate as Core's Go-compatible local/backend
identity. Preserve verified mTLS, separate observability trust and fixed
sidecar destinations. Do not infer `TRUSTED_PROXIES` from a host loopback address:
the real peer seen through rootless networking must be measured/reviewed.

Resolve the full canonical `.env`, then render/export it through
[SYSTEMD.md](SYSTEMD.md). The existing renderer must reject this partial file.
Never bypass that rejection or copy it into live service environment files.

## Checks

```sh
python3 -B -m unittest discover -s deploy/host -p test_prepare_principal_env.py -v
python3 -B -m unittest discover -s deploy/host -p test_export_systemd.py -v
```

These test staging/permission boundaries and exporter behavior, not Core startup,
interactive VPN login, an established database or working VPN traffic.

The generated application keys are unused and still require an independently
recoverable encrypted backup before activation. The pending categories in
`readiness.json` are deliberately unresolved; no production-ready environment,
database, mTLS sidecar deployment or VPN connectivity is claimed.
