#!/usr/bin/env python3
"""Stage only confirmed principal settings and fresh, unused host-local keys.

Does not provision a database, install units, open ports or activate services.
Private output is deliberately incomplete and must not be used for deployment.
"""

import argparse
import base64
import json
import os
from pathlib import Path
import secrets
import subprocess
import uuid

CORE_IMAGE = "ghcr.io/goastian/midori-vpn-core:2.0.0-rc.11"
CONTROL_IMAGE = "ghcr.io/goastian/midori-vpn-control:2.0.0-rc.11"
IMAGE_DIGESTS = {
    CORE_IMAGE: "sha256:b3b1bb1c9984323b311bcbd74b1ffaa04c2375213d3558017460f2464cf6f32f",
    CONTROL_IMAGE: "sha256:1a594ff0fed0dc9cb78ea938554bfd3db1e238ff50919dae579dbefd8ea7c66e",
}
EXPECTED_AUTH = {
    "PUBLIC_BASE_URL": "https://vpn.astian.org",
    "CORS_ALLOWED_ORIGINS": "https://vpn.astian.org",
    "AUTHENTIK_ISSUER": "https://accounts.astian.org/application/o/midori-vpn/",
    "AUTHENTIK_CLIENT_ID": "60mBgw8BHTvKRPYVhDTJGoKEt30QYG3b7Sv0RFNd",
    "AUTHENTIK_CLIENT_SECRET": "",
    "AUTHENTIK_JWKS_URL": "https://accounts.astian.org/application/o/midori-vpn/jwks/",
    "AUTHENTIK_INTROSPECTION_URL": "https://accounts.astian.org/application/o/introspect/",
    "CONTROL_OAUTH_REDIRECT_URI": "https://vpn.astian.org/auth/callback",
    "OAUTH_ALLOWED_REDIRECT_URIS": "https://vpn.astian.org/auth/callback,https://vpn.astian.org/extension/callback,http://127.0.0.1:7071/oauth/callback",
    "EXTENSION_CALLBACK_PATH": "/extension/callback",
}
PENDING = {
    "management": "Distinct Go-compatible local/backend mTLS identities, sidecar origins/listeners and renewal; do not substitute the PQ root.",
    "observability": "Separate observability PKI, private network/targets, pinned Prometheus/Grafana images and limits.",
    "database": "Pinned PostgreSQL 19, PgBouncer and Redis images; isolated pod storage and verified migration/backup ordering.",
    "network": "Reviewed WireGuard subnet/port/DNS, host/container binds, trusted reverse-proxy addresses and collision checks on both hosts.",
    "admission_limits": "Reviewed device, connection and WebSocket limits; optional transport enablement.",
    "billing": "Existing MidoriVPN service credential and signed notification secret, transferred securely without rotation; acceptance checks.",
    "enrollment": "Principal initial bootstrap versus later enrolled state; regional identity/capacity remains separate.",
    "key_recovery": "Encrypted independent recovery copy of the staged application secrets before activation; keys have not protected production data yet.",
}


def load_auth(path):
    if path.is_symlink() or not path.is_file() or path.stat().st_mode & 0o777 != 0o600:
        raise ValueError("OIDC input must be a regular 0600 file")
    values = {}
    for line in path.read_text().splitlines():
        if not line or line.startswith("#"):
            continue
        key, separator, value = line.partition("=")
        if not separator or key in values:
            raise ValueError("Invalid or duplicate OIDC key")
        values[key] = value
    if values != EXPECTED_AUTH:
        raise ValueError("OIDC fragment differs from the reviewed production provider")
    return values


def generate_identity():
    command = [
        "podman", "run", "--rm", "--network=none", "--cap-drop=ALL",
        "--security-opt=no-new-privileges", "--entrypoint=openssl",
        "localhost/astian-pq-openssl:3.5.10",
    ]
    private = subprocess.run(
        command + ["genpkey", "-algorithm", "ED25519", "-outform", "DER"],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    ).stdout
    public = subprocess.run(
        command[:2] + ["-i"] + command[2:] + [
            "pkey", "-inform", "DER", "-pubout", "-outform", "DER",
        ],
        input=private, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    ).stdout
    if len(private) != 48 or private[:16].hex() != "302e020100300506032b657004220420":
        raise ValueError("Unexpected Ed25519 private key encoding")
    if len(public) != 44 or public[:12].hex() != "302a300506032b6570032100":
        raise ValueError("Unexpected Ed25519 public key encoding")
    encode = lambda value: base64.urlsafe_b64encode(value).rstrip(b"=").decode()
    return encode(private[-32:]), encode(public[-32:])


def build_values(auth, private_key, public_key):
    key_id = str(uuid.uuid4())
    replay_password = secrets.token_hex(32)
    values = dict(auth)
    values.update({
        "DEPLOYMENT_PROFILE": "principal",
        "CORE_NODE_NAME": "principal",
        "APP_ENV": "production",
        "DOMAIN": "vpn.astian.org",
        "CORE_IMAGE": CORE_IMAGE,
        "CONTROL_IMAGE": CONTROL_IMAGE,
        "MANAGEMENT_HOST_BIND": "10.254.240.1",
        "MANAGEMENT_PEER_ADDRESS": "10.254.240.2",
        "MANAGEMENT_HTTPS_PORT": "8443",
        "CONTROL_NODE_ID": key_id,
        "CONTROL_NODE_PRIVATE_KEY": private_key,
        "NODE_AUTHORIZED_KEYS": f"{key_id}={public_key}",
        "TRANSPORT_TOKEN_ISSUER": "https://vpn.astian.org",
        "TRANSPORT_TOKEN_AUTHORIZED_KEYS": f"{key_id}={public_key}",
        "CONTROL_DATA_ENCRYPTION_KEY": base64.b64encode(secrets.token_bytes(32)).decode(),
        "CORE_TLS_SKIP_VERIFY": "false",
        "CORE_ALLOW_INSECURE_HTTP": "false",
        "ALLOW_LEGACY_HMAC_TRANSPORT_TOKENS": "false",
        "REDIS_PASSWORD": replay_password,
        "REDIS_DB": "0",
        "NODE_AUTH_REDIS_URL": f"redis://:{replay_password}@127.0.0.1:6379/1",
        "POSTGRES_DB": "midorivpn",
        "POSTGRES_ADMIN_USER": "midorivpn_admin",
        "POSTGRES_OWNER_ROLE": "midorivpn_owner",
        "POSTGRES_MIGRATOR_USER": "midorivpn_migrator",
        "POSTGRES_RUNTIME_USER": "midorivpn_runtime",
        "POSTGRES_BACKUP_USER": "midorivpn_backup",
        "PGBOUNCER_ADMIN_USER": "midorivpn_pooler_admin",
        "GRAFANA_ADMIN_USER": "midorivpn-admin",
    })
    for key in (
        "POSTGRES_ADMIN_PASSWORD", "POSTGRES_MIGRATOR_PASSWORD",
        "POSTGRES_RUNTIME_PASSWORD", "POSTGRES_BACKUP_PASSWORD",
        "PGBOUNCER_ADMIN_PASSWORD", "GRAFANA_ADMIN_PASSWORD",
    ):
        values[key] = secrets.token_hex(32)
    return values


def stage(auth_path, output):
    auth = load_auth(auth_path)
    if output.exists() or output.is_symlink():
        raise ValueError("Refusing to overwrite an existing destination")
    if output.parent.is_symlink() or not output.parent.is_dir():
        raise ValueError("Destination parent must already be a real private directory")
    if output.parent.stat().st_mode & 0o777 != 0o700:
        raise ValueError("Destination parent must have permissions 0700")
    private, public = generate_identity()
    values = build_values(auth, private, public)
    output.mkdir(mode=0o700)
    contents = (
        "# INCOMPLETE STAGING ONLY. NOT AN ACTIVATABLE PRODUCTION ENVIRONMENT.\n"
        "# Private application secrets; never commit, print or source globally.\n"
        + "".join(f"{key}={value}\n" for key, value in values.items())
    )
    for name, text in {
        "principal.env.staged": contents,
        "readiness.json": json.dumps({
            "status": "blocked-not-activated",
            "image_digests": IMAGE_DIGESTS,
            "pending": PENDING,
            "warning": "No legacy database credentials, management/PQ keys or Payments credentials were copied.",
        }, indent=2) + "\n",
    }.items():
        fd = os.open(output / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as file:
            file.write(text)
    print("Staged unused host-local keys and reviewed settings; deployment BLOCKED. No secret values printed.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--auth-fragment", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    stage(args.auth_fragment, args.output_dir)
