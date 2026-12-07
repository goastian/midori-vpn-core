# Production observability issuance

Observability has a dedicated Ed25519 CA, separate from management, public
HTTPS and client VPN trust. Endpoint keys are created under the dedicated
`midorivpn` account on their destination host, with the existing containerized
OpenSSL tooling. No runtime, package or CA key is installed on a host.

`observability.py prepare --role principal|regional --output-dir ABSOLUTE_PATH`
requires a fresh destination under an existing 0700 parent. It creates:

- principal: `server.key`/CSR for DNS `midorivpn-core`, and
  `prometheus.key`/CSR for the exact client URI
  `spiffe://midorivpn/observability/prometheus`;
- regional: `server.key`/CSR for IP `10.254.240.2`.

Bring back **only** `*.csr` and `public-csrs.json` to
`~/.local/share/astian/pki/vpn-observability-2026/csr/{principal,regional}/`.
The tool validates the exact inventory, request signatures, distinct Ed25519
public keys and checksums before asking the operator to create a CA.

From your own local terminal, run:

```sh
bash deploy/pki/issue-observability.sh
```

Enter `CREATE-OBSERVABILITY-CA`, then choose a strong unique password directly
in OpenSSL's terminal prompts. Never give the password to the agent or put it
in command arguments, files or environment variables. The new root is
encrypted locally, valid for 365 days, with pathlen 0. Leaves last 30 days,
are non-CA, have exact role SANs and allow only their intended server/client
purpose. CSR-supplied extensions are ignored. Existing roots are untouched.
Partial or existing destinations are never overwritten.

The operator owns independent CA recovery. The signing key stays under
`vpn-observability-2026/root/root.key` and is **never** copied to a server.
Only the issued public certificates and CA certificate return to hosts,
after fingerprint, key matching, purpose, SAN and expiry validation.
Use the same tool's `install --role principal|regional --issued-dir ABSOLUTE_PATH
--key-dir ABSOLUTE_PATH --root-fingerprint SHA256` under the dedicated key
owner. It checks the exact public inventory and hashes, pinned root,
existing key/CSR permissions, key match, exclusive EKU, fixed SAN, non-CA
constraints and minimum remaining validity before placing any public files.
Existing certificates are never overwritten. CA signing keys are not inputs.
Do not start the metrics listener or install trust during preparation.
Activation must also test principal discovery, real regional scrapes and
unauthorized client rejection, and arrange expiry monitoring and renewal.

Tests use a disposable CA, not production roots:

```sh
python3 -B -m unittest discover -s deploy/pki -p test_observability.py -v
```
