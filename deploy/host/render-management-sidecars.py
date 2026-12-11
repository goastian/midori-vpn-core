#!/usr/bin/env python3
"""Administrative-only renderer for fixed-origin management PQ sidecars.

Reads settings but never reads/copies private endpoint keys or starts services.
"""
import argparse
from pathlib import Path
import re

SIDECAR_KEYS = (
    "MANAGEMENT_PQ_SIDECAR_IMAGE", "MANAGEMENT_PQ_PKI_DIR",
    "MANAGEMENT_LOCAL_PKI_DIR", "MANAGEMENT_PQ_PEER_CLIENT_SERIAL",
    "MANAGEMENT_LOCAL_CALLER_SERIAL",
)


def load(path):
    if path.is_symlink() or not path.is_file() or path.stat().st_mode & 0o777 != 0o600:
        raise ValueError("Environment must be a regular private 0600 file")
    result = {}
    contents = path.read_bytes().decode()
    if "\r" in contents:
        raise ValueError("Carriage returns are not accepted")
    for line in contents.splitlines():
        if not line or line.startswith("#"):
            continue
        key, separator, value = line.partition("=")
        if not separator or key in result or not re.fullmatch(r"[A-Z][A-Z0-9_]*", key):
            raise ValueError("Invalid or duplicate environment entry")
        result[key] = value
    return result


def serial(value):
    if not re.fullmatch(r"[0-9A-Fa-f]{1,40}", value) or int(value, 16) == 0:
        raise ValueError("Expected a nonzero approved certificate serial")
    return format(int(value, 16), "X")


def validate(cfg):
    for key in SIDECAR_KEYS:
        if not cfg.get(key):
            raise ValueError("Missing sidecar setting: " + key)
    role = {"principal": "principal", "core-node": "regional"}[cfg["DEPLOYMENT_PROFILE"]]
    own, peer = ("10.254.240.1", "10.254.240.2") if role == "principal" else ("10.254.240.2", "10.254.240.1")
    usa_serial = cfg.get("MANAGEMENT_PQ_USA_CLIENT_SERIAL", "")
    if usa_serial:
        if role != "principal" or serial(usa_serial) == serial(cfg["MANAGEMENT_PQ_PEER_CLIENT_SERIAL"]):
            raise ValueError("USA client serial must be distinct and configured only on the principal")
    if role == "regional" and cfg["MANAGEMENT_HOST_BIND"] == "10.254.240.3":
        role, own = "usa", "10.254.240.3"
    if cfg["MANAGEMENT_HOST_BIND"] != own or cfg["MANAGEMENT_PEER_ADDRESS"] != peer:
        raise ValueError("Sidecar profile requires the reviewed principal/regional overlay")
    for key in ("MANAGEMENT_PQ_PKI_DIR", "MANAGEMENT_LOCAL_PKI_DIR"):
        if not re.fullmatch(r"/[A-Za-z0-9._/-]+", cfg[key]) or ".." in Path(cfg[key]).parts:
            raise ValueError("Unsafe PKI path")
    image = cfg["MANAGEMENT_PQ_SIDECAR_IMAGE"]
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*(?::[0-9]+)?/[A-Za-z0-9._/-]+:[0-9]+\.[0-9]+\.[0-9]+(?:[._-][A-Za-z0-9][A-Za-z0-9._-]*)?", image):
        raise ValueError("Sidecar image requires a fully-qualified exact version")
    port = cfg["MANAGEMENT_HTTPS_PORT"]
    if not re.fullmatch(r"[1-9][0-9]{3,4}", port) or not 1024 <= int(port) <= 65535:
        raise ValueError("Invalid management port")
    reserved = {24444, 24445, 24446, 24447, 24448, int(port)}
    if len(reserved) != 6:
        raise ValueError("Sidecar TCP port collision")
    app_ports = [cfg["VPN_CORE_PORT"], cfg["OBSERVABILITY_MTLS_PORT"]]
    if cfg.get("PROXY_ENABLED") == "true":
        app_ports.append(cfg["PROXY_PORT"])
    if role == "principal":
        app_ports.append(cfg["CONTROL_CONTAINER_PORT"])
    if any(int(value) in reserved for value in app_ports):
        raise ValueError("Sidecar port collides with an application TCP listener")
    local, pq = cfg["MANAGEMENT_LOCAL_PKI_DIR"], cfg["MANAGEMENT_PQ_PKI_DIR"]
    backend_role = "regional" if role == "usa" else role
    if local == pq:
        raise ValueError("Local and PQ PKI directories must be distinct")
    expected = {
        "MANAGEMENT_BACKEND_ADDR": "127.0.0.1:24446",
        "MANAGEMENT_TLS_CA": local + "/root.crt",
        "MANAGEMENT_TLS_CLIENT_CERT": local + "/caller-client.crt",
        "MANAGEMENT_TLS_CLIENT_KEY": local + "/caller-client.key",
        "MANAGEMENT_BACKEND_TLS_CERT": local + "/backend-server.crt",
        "MANAGEMENT_BACKEND_TLS_KEY": local + "/backend-server.key",
        "MANAGEMENT_BACKEND_CLIENT_CA": local + "/root.crt",
        "MANAGEMENT_BACKEND_ALLOWED_CLIENT_URI": "spiffe://vpn.astian.org/local-management/" + backend_role + "/backend-client",
        "MANAGEMENT_TLS_CERT": pq + "/" + role + "-server.crt",
        "MANAGEMENT_TLS_KEY": pq + "/" + role + "-server.key",
    }
    if any(cfg.get(key) != value for key, value in expected.items()):
        raise ValueError("Sidecar identity/backend settings differ from fixed role profiles")
    routes = cfg["MANAGEMENT_TLS_LOCAL_ROUTES"].split(",")
    parsed = [item.split("=", 1) for item in routes]
    if any(len(pair) != 2 for pair in parsed):
        raise ValueError("Malformed local route")
    expected_routes = {"https://" + peer + ":" + port: "127.0.0.1:24444"}
    if role == "principal":
        expected_routes["https://" + own + ":" + port] = "127.0.0.1:24445"
        if usa_serial:
            expected_routes["https://10.254.240.3:" + port] = "127.0.0.1:24448"
    if len(parsed) != len(expected_routes) or dict(parsed) != expected_routes:
        raise ValueError("Local routes must match the exact fixed sidecar destinations")
    serial(cfg["MANAGEMENT_PQ_PEER_CLIENT_SERIAL"])
    serial(cfg["MANAGEMENT_LOCAL_CALLER_SERIAL"])
    return role, own, peer, port


def locations(target, principal, upstream):
    # Prefix peer matching deliberately preserves percent-escaped '/' in WG keys:
    # nginx normalizes for location selection, but proxy_pass has no URI suffix,
    # so it forwards the original request URI/query, without rewriting it.
    allowed = [
        "location = /health { limit_except GET { deny all; }",
        "location = /api/v1/stats { limit_except GET { deny all; }",
        "location = /api/v1/peers { limit_except GET POST { deny all; }",
        "location ^~ /api/v1/peers/ { limit_except GET PUT DELETE { deny all; }",
    ]
    if principal:
        allowed += [
            "location = /api/v1/node/enroll { limit_except POST { deny all; }",
            "location = /api/v1/node/heartbeat { limit_except POST { deny all; }",
            "location = /api/v1/node/proxy-access { limit_except POST { deny all; }",
            "location = /api/v1/node/proxy-data { limit_except POST { deny all; }",
            "location = /api/v1/node/desired-state { limit_except GET { deny all; }",
        ]
    return "\n".join(
        "        " + opening + "\n" + upstream +
        "            proxy_pass https://" + target + ";\n        }"
        for opening in allowed
    ) + "\n        location / { return 404; }\n"


def proxy(identity, trust, name):
    return """            proxy_http_version 1.1;
            proxy_set_header Host $http_host;
            proxy_set_header Connection close;
            proxy_ssl_server_name on;
            proxy_ssl_name """ + name + """;
            proxy_ssl_verify on;
            proxy_ssl_verify_depth 1;
            proxy_ssl_trusted_certificate """ + trust + """;
            proxy_ssl_certificate """ + identity + """.crt;
            proxy_ssl_certificate_key """ + identity + """.key;
            proxy_ssl_protocols TLSv1.3;
            proxy_ssl_conf_command Groups X25519MLKEM768;
            proxy_ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384;
            proxy_ssl_session_reuse off;
            proxy_next_upstream off;
            proxy_intercept_errors off;
            proxy_connect_timeout 5s;
            proxy_read_timeout 35s;
"""


def server(listen, certificate, trust, authorized, routes):
    return """    server {
        listen """ + listen + """ ssl;
        server_name _;
        ssl_certificate """ + certificate + """.crt;
        ssl_certificate_key """ + certificate + """.key;
        ssl_client_certificate """ + trust + """;
        ssl_verify_client on;
        ssl_verify_depth 1;
        ssl_protocols TLSv1.3;
        ssl_ecdh_curve X25519MLKEM768;
        ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384;
        ssl_session_cache off;
        ssl_session_tickets off;
        if ($""" + authorized + """ = 0) { return 403; }
""" + routes + "    }\n"


def render(cfg, directory, runtime):
    role, _, peer, port = validate(cfg)
    if not runtime.is_absolute() or not re.fullmatch(r"/[A-Za-z0-9_./-]+", str(runtime)) or ".." in runtime.parts:
        raise ValueError("Invalid runtime directory")
    for folder in (directory, directory / "config"):
        if folder.is_symlink() or not folder.is_dir() or folder.stat().st_mode & 0o777 != 0o700:
            raise ValueError("Output must be the existing private renderer staging tree")
    local, pq = cfg["MANAGEMENT_LOCAL_PKI_DIR"], cfg["MANAGEMENT_PQ_PKI_DIR"]
    local_mounts = {"root.crt", "backend-client.crt", "backend-client.key", "to-principal-server.crt", "to-principal-server.key"}
    if role == "principal":
        local_mounts |= {"to-regional-server.crt", "to-regional-server.key"}
        if cfg.get("MANAGEMENT_PQ_USA_CLIENT_SERIAL"):
            local_mounts |= {"to-usa-server.crt", "to-usa-server.key"}
    pq_mounts = {"root.crt"} | {role + "-" + name + suffix for name in ("server", "client") for suffix in (".crt", ".key")}
    text = """worker_processes 1;
master_process off;
user root root;
pid /tmp/nginx.pid;
error_log /dev/stderr warn;
events { worker_connections 256; }
http {
    access_log off;
    server_tokens off;
    client_max_body_size 1m;
    client_header_timeout 10s;
    client_body_timeout 15s;
    keepalive_timeout 5s;
    client_body_temp_path /tmp/client-body;
    proxy_temp_path /tmp/proxy;
    fastcgi_temp_path /tmp/fastcgi;
    uwsgi_temp_path /tmp/uwsgi;
    scgi_temp_path /tmp/scgi;
"""
    for variable, key in (("caller_ok", "MANAGEMENT_LOCAL_CALLER_SERIAL"), ("peer_ok", "MANAGEMENT_PQ_PEER_CLIENT_SERIAL")):
        accepted = [serial(cfg[key])]
        if variable == "peer_ok" and cfg.get("MANAGEMENT_PQ_USA_CLIENT_SERIAL"):
            accepted.append(serial(cfg["MANAGEMENT_PQ_USA_CLIENT_SERIAL"]))
        entries = "".join(" ~*^0*" + value + "$ 1;" for value in accepted)
        text += "    map $ssl_client_serial $" + variable + " { default 0;" + entries + " }\n"
    backend = proxy("/local/backend-client", "/local/root.crt", "127.0.0.1")
    text += server("0.0.0.0:" + port, "/pq/" + role + "-server", "/pq/root.crt", "peer_ok",
                   locations("127.0.0.1:24446", role == "principal", backend))
    destination = "regional" if role == "principal" else "principal"
    outgoing = proxy("/pq/" + role + "-client", "/pq/root.crt", peer)
    text += server("127.0.0.1:24444", "/local/to-" + destination + "-server", "/local/root.crt", "caller_ok",
                   locations(peer + ":" + port, destination == "principal", outgoing))
    if role == "principal":
        text += server("127.0.0.1:24445", "/local/to-principal-server", "/local/root.crt", "caller_ok",
                       locations("127.0.0.1:24446", True, backend))
        if cfg.get("MANAGEMENT_PQ_USA_CLIENT_SERIAL"):
            usa = proxy("/pq/principal-client", "/pq/root.crt", "10.254.240.3")
            text += server("127.0.0.1:24448", "/local/to-usa-server", "/local/root.crt", "caller_ok",
                           locations("10.254.240.3:" + port, False, usa))
    text += """    server {
        listen 127.0.0.1:24447;
        location = /livez { return 204; }
        location / { return 404; }
    }
}
"""
    unit = """[Unit]
Description=MidoriVPN fixed-origin PQ management sidecar

[Container]
ContainerName=midorivpn-management-pq
Pod=midorivpn.pod
Image=""" + cfg["MANAGEMENT_PQ_SIDECAR_IMAGE"] + """
Pull=never
Volume=""" + str(runtime) + """/config/management-pq.conf:/etc/nginx/midorivpn-management.conf:ro,Z
ReadOnly=true
ReadOnlyTmpfs=false
NoNewPrivileges=true
DropCapability=all
Tmpfs=/tmp:rw,noexec,nosuid,nodev,size=32m
PidsLimit=128
HealthCmd=wget -q -O /dev/null http://127.0.0.1:24447/livez
HealthInterval=5s
HealthTimeout=3s
HealthRetries=12
Notify=healthy
"""
    for folder, destination, names in ((local, "/local", local_mounts), (pq, "/pq", pq_mounts)):
        for name in sorted(names):
            unit += "Volume=" + folder + "/" + name + ":" + destination + "/" + name + ":ro,z\n"
    unit += """
[Service]
Restart=always
RestartSec=5
TimeoutStartSec=90
"""
    for path, contents in (
        (directory / "config/management-pq.conf", text),
        (directory / "midorivpn-management-pq.container", unit),
    ):
        with path.open("x") as file:
            file.write(contents)
        path.chmod(0o600)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env-file", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    args = parser.parse_args()
    render(load(args.env_file), args.output_dir, args.runtime_dir)
