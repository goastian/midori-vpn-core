import importlib.util
from pathlib import Path
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location("sidecars", Path(__file__).with_name("render-management-sidecars.py"))
sidecars = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(sidecars)


def settings(role="principal", base="/host"):
    local, pq = str(Path(base) / "local"), str(Path(base) / "pq")
    own, peer = ("10.254.240.1", "10.254.240.2") if role == "principal" else ("10.254.240.2", "10.254.240.1")
    routes = "https://" + peer + ":8443=127.0.0.1:24444"
    if role == "principal":
        routes += ",https://" + own + ":8443=127.0.0.1:24445"
    return {
        "DEPLOYMENT_PROFILE": "principal" if role == "principal" else "core-node",
        "MANAGEMENT_PQ_SIDECAR_IMAGE": "localhost/midorivpn-management-pq:1.31.10-openssl3.5.10",
        "MANAGEMENT_PQ_PKI_DIR": pq, "MANAGEMENT_LOCAL_PKI_DIR": local,
        "MANAGEMENT_PQ_PEER_CLIENT_SERIAL": "22", "MANAGEMENT_LOCAL_CALLER_SERIAL": "11",
        "MANAGEMENT_HOST_BIND": own, "MANAGEMENT_PEER_ADDRESS": peer,
        "MANAGEMENT_HTTPS_PORT": "8443", "VPN_CORE_PORT": "8085",
        "CONTROL_CONTAINER_PORT": "8080", "OBSERVABILITY_MTLS_PORT": "9443",
        "PROXY_ENABLED": "false",
        "MANAGEMENT_BACKEND_ADDR": "127.0.0.1:24446",
        "MANAGEMENT_TLS_CA": local + "/root.crt",
        "MANAGEMENT_TLS_CLIENT_CERT": local + "/caller-client.crt",
        "MANAGEMENT_TLS_CLIENT_KEY": local + "/caller-client.key",
        "MANAGEMENT_BACKEND_TLS_CERT": local + "/backend-server.crt",
        "MANAGEMENT_BACKEND_TLS_KEY": local + "/backend-server.key",
        "MANAGEMENT_BACKEND_CLIENT_CA": local + "/root.crt",
        "MANAGEMENT_BACKEND_ALLOWED_CLIENT_URI": "spiffe://vpn.astian.org/local-management/" + role + "/backend-client",
        "MANAGEMENT_TLS_CERT": pq + "/" + role + "-server.crt",
        "MANAGEMENT_TLS_KEY": pq + "/" + role + "-server.key",
        "MANAGEMENT_TLS_LOCAL_ROUTES": routes,
        "CONTROL_NODE_PRIVATE_KEY": "MUST-NOT-REACH-SIDECAR",
        "POSTGRES_RUNTIME_PASSWORD": "MUST-NOT-REACH-SIDECAR",
    }


class SidecarRendererTest(unittest.TestCase):
    def render(self, cfg):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        directory = Path(temp.name)
        directory.chmod(0o700)
        (directory / "config").mkdir(mode=0o700)
        sidecars.render(cfg, directory, Path("/runtime"))
        return directory, (directory / "config/management-pq.conf").read_text(), (directory / "midorivpn-management-pq.container").read_text()

    def test_principal_fixed_destinations_and_least_privilege(self):
        directory, config, unit = self.render(settings())
        self.assertIn("proxy_pass https://10.254.240.2:8443;", config)
        self.assertIn("proxy_pass https://127.0.0.1:24446;", config)
        self.assertIn("listen 127.0.0.1:24445 ssl;", config)
        self.assertIn("proxy_ssl_name 10.254.240.2;", config)
        self.assertIn("proxy_ssl_name 127.0.0.1;", config)
        self.assertIn("proxy_set_header Host $http_host;", config)
        self.assertNotIn("proxy_pass http://", config)
        self.assertNotIn("proxy_ssl_verify off", config)
        self.assertNotIn("proxy_pass https://$", config)
        self.assertNotIn("X-Node-", config)
        self.assertNotIn("EnvironmentFile=", unit)
        self.assertNotIn("MUST-NOT-REACH", config + unit)
        for forbidden in ("caller-client.key", "backend-server.key", "root.key", "PublishPort="):
            self.assertNotIn(forbidden, unit)
        self.assertIn("backend-client.key:/local/backend-client.key:ro,z", unit)
        for required in ("DropCapability=all", "NoNewPrivileges=true", "ReadOnly=true", "Pod=midorivpn.pod"):
            self.assertIn(required, unit)
        self.assertNotIn("Requires=midorivpn-core.service", unit)
        for file in directory.rglob("*"):
            if file.is_file():
                self.assertEqual(file.stat().st_mode & 0o777, 0o600)

    def test_regional_only_sends_node_enrollment_to_principal(self):
        _, config, unit = self.render(settings("regional"))
        self.assertNotIn("listen 127.0.0.1:24445", config)
        self.assertNotIn("to-regional-server", unit)
        self.assertIn("proxy_pass https://10.254.240.1:8443;", config)
        inbound = config.split("listen 0.0.0.0:8443 ssl;", 1)[1].split("    server {", 1)[0]
        self.assertNotIn("/api/v1/node/", inbound)
        outgoing = config.split("listen 127.0.0.1:24444 ssl;", 1)[1]
        self.assertIn("/api/v1/node/enroll", outgoing)

    def test_unsafe_or_ambiguous_values_are_rejected(self):
        invalid = {
            "MANAGEMENT_PQ_PEER_CLIENT_SERIAL": '22"; return 200;',
            "MANAGEMENT_LOCAL_CALLER_SERIAL": "0",
            "MANAGEMENT_PQ_SIDECAR_IMAGE": "nginx:latest",
            "MANAGEMENT_LOCAL_PKI_DIR": "/private/../other",
            "MANAGEMENT_PEER_ADDRESS": "127.0.0.1",
            "MANAGEMENT_BACKEND_ADDR": "0.0.0.0:24446",
            "MANAGEMENT_BACKEND_TLS_KEY": "/foreign/server.key",
            "VPN_CORE_PORT": "24444",
            "MANAGEMENT_HTTPS_PORT": "24446",
            "MANAGEMENT_TLS_LOCAL_ROUTES": "https://10.254.240.2:8443=127.0.0.1:24445",
            "MANAGEMENT_TLS_CLIENT_KEY": "",
            "MANAGEMENT_BACKEND_ALLOWED_CLIENT_URI": "spiffe://vpn.astian.org/local-management/principal/caller-client",
        }
        for key, value in invalid.items():
            with self.subTest(key=key):
                cfg = settings()
                cfg[key] = value
                with self.assertRaises((ValueError, KeyError)):
                    sidecars.validate(cfg)

    def test_usa_routes_keep_separate_serials_and_fixed_destinations(self):
        principal = settings()
        principal["MANAGEMENT_PQ_USA_CLIENT_SERIAL"] = "33"
        principal["MANAGEMENT_TLS_LOCAL_ROUTES"] += ",https://10.254.240.3:8443=127.0.0.1:24448"
        _, config, unit = self.render(principal)
        self.assertIn("~*^0*22$ 1; ~*^0*33$ 1;", config)
        self.assertIn("proxy_ssl_name 10.254.240.3;", config)
        self.assertIn("to-usa-server.key:/local/to-usa-server.key:ro,z", unit)
        principal["MANAGEMENT_PQ_USA_CLIENT_SERIAL"] = "0022"
        with self.assertRaises(ValueError):
            sidecars.validate(principal)

        usa = settings("regional")
        usa["MANAGEMENT_HOST_BIND"] = "10.254.240.3"
        for key in ("MANAGEMENT_TLS_CERT", "MANAGEMENT_TLS_KEY"):
            usa[key] = usa[key].replace("/regional-server.", "/usa-server.")
        _, config, unit = self.render(usa)
        self.assertIn("proxy_pass https://10.254.240.1:8443;", config)
        self.assertIn("usa-client.key:/pq/usa-client.key:ro,z", unit)
        self.assertNotIn("10.254.240.2", config)

    def test_empty_group_and_duplicate_origins_are_rejected(self):
        cfg = settings()
        cfg["MANAGEMENT_PQ_SIDECAR_IMAGE"] = ""
        with self.assertRaises(ValueError):
            sidecars.validate(cfg)
        cfg = settings()
        cfg["MANAGEMENT_PQ_PKI_DIR"] = cfg["MANAGEMENT_LOCAL_PKI_DIR"]
        with self.assertRaises(ValueError):
            sidecars.validate(cfg)
        cfg = settings()
        cfg["MANAGEMENT_TLS_LOCAL_ROUTES"] += ",https://10.254.240.1:8443=127.0.0.1:24445"
        with self.assertRaises(ValueError):
            sidecars.validate(cfg)

    def test_loader_rejects_public_symlink_and_crlf_environment(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "input.env"
            source.write_bytes(b"EXAMPLE=value\r\n")
            source.chmod(0o600)
            with self.assertRaises(ValueError):
                sidecars.load(source)
            source.write_text("EXAMPLE=value\n")
            source.chmod(0o644)
            with self.assertRaises(ValueError):
                sidecars.load(source)
            source.chmod(0o600)
            alias = source.with_name("alias.env")
            alias.symlink_to(source)
            with self.assertRaises(ValueError):
                sidecars.load(alias)


if __name__ == "__main__":
    unittest.main()
