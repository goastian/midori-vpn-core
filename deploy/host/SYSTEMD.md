# Plain systemd services with Podman 4.9

This deployment method supports existing Podman 4.9 hosts without replacing
the host runtime or modifying workloads outside MidoriVPN.

## Source of truth and export

Keep the existing profile validation, secret separation, PostgreSQL migration
ordering, volume definitions and security settings in `render-quadlets.sh`.
Use modern Quadlet **on the administrative/build machine only** to compile
those inputs into ordinary `.service` files:

```sh
bash deploy/host/render-quadlets.sh \
  --env-file /private/vpn.env --output-dir /private/validated-quadlet \
  --runtime-dir /opt/midorivpn/.config/midorivpn/systemd

python3 deploy/host/export-systemd.py \
  --bundle /private/validated-quadlet \
  --output-dir /private/plain-systemd \
  --runtime-dir /opt/midorivpn/.config/midorivpn/systemd
```

The input/output must be new private directories. The export verifies the
input checksum manifest and creates a fresh output manifest. It does not run
Podman, read secret values into command arguments or activate any service.
The build machine needs a recent Quadlet generator; **production does not**.
Do not install the source `.pod`/`.container` files in a production generator
directory or use `install-quadlets.sh` for this exported bundle.

Podman 4.9 lacks `--sdnotify=healthy`. The export uses its supported
`--sdnotify=conmon` plus a bounded `ExecStartPost` health check; dependent
services cannot proceed merely because a container is running. Health failure
kills the container so the existing systemd restart policy can recover it.
Oneshot database policy/migration units keep their foreground exit status.
The unavailable newer optional network-wait helper is omitted; existing
network ordering and service dependencies are retained.

## Installation boundary

Use a dedicated **midorivpn** user and its own rootless Podman storage.
Confirm subordinate IDs, user bus and linger.
First inspect/export and verify the bundle and all command-line flags against
the installed Podman. Pull only the reviewed images into that user's storage.
Check host port collisions before starting anything.

For a **fresh, previously absent** destination, install the selected scope's
contents at the exact `--runtime-dir`, including `env/`, `config/` and executable
`wait-container-health.sh`. Keep directories 0700, units/environment files
0600 and the health helper 0700. Verify `SHA256SUMS` before copying.
Only the three credential-free Grafana provisioning/dashboard files under
`config/` remain 0644 so container UID 472 can read the individual mounts;
their host parent directories remain 0700. The exporter preserves this exact
allowlist and keeps every other configuration/environment file 0600.
Link the installed `.service` paths with `systemctl --user link` (or system
scope for reviewed optional rootful gateways), reload and run
`systemd-analyze --user verify` before manual activation.

Do not overwrite existing units or start both generated Quadlet and plain
systemd definitions of the same service. Upgrades require an owned-unit backup
and stop/restart/rollback review, not `--replace` against unreviewed names.
Enable only reviewed entry points after all production gates pass. This
document and exporter do not claim a complete production installation.

## Remaining gates

Re-run exporter tests on the administrative machine:

```sh
python3 -B -m unittest discover -s deploy/host -p test_export_systemd.py -v
```

Production environment values and approved images, dedicated account/storage,
service endpoint certificates from the locally encrypted root, protected local
TLS plus PQ sidecars, enrollment and billing/admission configuration, and real
VPN traffic/rollback verification remain required. Plain systemd removes the
Quadlet runtime-version blocker; it does not bypass these gates.

### Datastore runtime checks — 2026-12-06

The capability-free PostgreSQL process must start as `User=postgres`, not
as root followed by `gosu`: switching UID/GID without capabilities fails.
Redis likewise starts as `User=redis`; the prior root process could answer
PING while lacking permission to save its RDB into the image-owned volume.
That caused SIGTERM shutdown to fail and require SIGKILL, losing recent
state. The renderer now uses Podman's `:U,Z` mount ownership adjustment on
**only the dedicated named VPN datastore volumes** before process startup.
It adds no process capabilities and does not touch shared-host databases.

`scripts/test-private-datastores.sh` checks actual rootless initialization,
password rejection, no published ports, zero effective capabilities,
`NoNewPrivs=1`, clean exit code 0 on stop, and Redis key persistence after
restart. Run it with reviewed disposable candidate image references:

```sh
POSTGRES_IMAGE=localhost/midorivpn-postgres:19.0.0-security-20261206 \
REDIS_IMAGE=localhost/midorivpn-redis:8.10.4-security-20261206 \
  bash scripts/test-private-datastores.sh
```

These are local acceptance candidates, **not signed production images**.
The PostgreSQL/Redis security recipes are in `deploy/postgres/Containerfile`
and `deploy/redis/Containerfile`; the pooler recipe remains under
`deploy/pgbouncer/`. Successful local scans and datastore tests do not waive
their publication, signature, reproducibility or production-host gates.
The current upstream Prometheus/Grafana candidates also fail the deployment
vulnerability gate and require a reviewed fix; do not add an exception or
silently omit observability to activate Core.

### Private metrics topology — 2026-12-06

The application pod has the stable private DNS alias `midorivpn-core`,
matching the principal observability server certificate. Prometheus and
Grafana run as separate containers on the private network. Prometheus uses
root **inside its rootless namespace**, zero capabilities and read-only key
mounts to read the host-owned 0600 client key; it does not become host root.
Its dedicated data volume is initialized with `:U,Z` ownership, as is
Grafana's separate volume for container UID 472.

The local rebuilt-image test now uses this separate-container private DNS
topology instead of placing all three services in one pod. It checks actual
DNS resolution, authorized mTLS scrapes and Grafana queries with persistent
private volumes. It still uses a disposable nginx metrics fixture, not live
production Core/fleet acceptance. No application traffic is relayed through
the administrative workstation.
