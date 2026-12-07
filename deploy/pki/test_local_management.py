import importlib.util
import hashlib
import json
import os
from pathlib import Path
import pty
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location(
    "local_management", Path(__file__).with_name("local-management.py"),
)
pki = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(pki)


class PreparationBoundariesTest(unittest.TestCase):
    def test_read_write_terminal_is_unbuffered_and_works_on_a_real_pty(self):
        master, slave = pty.openpty()
        try:
            with pki.open_terminal(os.ttyname(slave)) as terminal:
                self.assertFalse(terminal.seekable())
                self.assertTrue(terminal.readable())
                self.assertTrue(terminal.writable())
                terminal.write(b"tty-check")
                self.assertEqual(os.read(master, 64), b"tty-check")
        finally:
            os.close(slave)
            os.close(master)

    def test_terminal_open_failure_does_not_create_output_directories(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            base.chmod(0o700)
            csrs = base / "csr"
            csrs.mkdir()
            for role in pki.ROLES:
                folder = csrs / role
                folder.mkdir()
                identities = {}
                for name in pki.profiles(role):
                    content = b"public request fixture"
                    (folder / (name + ".csr")).write_bytes(content)
                    identities[name] = {"csr_sha256": hashlib.sha256(content).hexdigest()}
                (folder / "public-csrs.json").write_text(json.dumps({
                    "role": role, "identities": identities,
                }))
            output, roots = base / "issued", base / "roots"
            with (
                patch.object(pki.sys.stdin, "isatty", return_value=True),
                patch.object(pki.sys.stdout, "isatty", return_value=True),
                patch.object(pki, "run", return_value=b"Public Key Algorithm: ED25519"),
                patch("builtins.input", return_value="CREATE-LOCAL-CAS"),
                patch("builtins.print"),
                patch.object(pki, "open_terminal", side_effect=OSError("No controlling terminal")),
            ):
                with self.assertRaises(OSError):
                    pki.issue(csrs, output, roots)
            self.assertFalse(output.exists())
            self.assertFalse(roots.exists())

    def test_profiles_are_role_scoped_and_have_no_wildcard_sans(self):
        self.assertEqual(len(pki.profiles("principal")), 5)
        self.assertEqual(len(pki.profiles("regional")), 4)
        self.assertNotIn("to-regional-server", pki.profiles("regional"))
        text = pki.extensions("principal", "to-regional-server")
        self.assertIn("IP:10.254.240.2", text)
        self.assertNotIn("IP:127.0.0.1", text)
        self.assertIn("CA:FALSE", text)
        self.assertIn("serverAuth", text)
        self.assertNotIn("clientAuth", text)
        self.assertNotIn("*", text)

    def test_unknown_host_and_identity_are_rejected(self):
        with self.assertRaises(ValueError):
            pki.profiles("other")
        with self.assertRaises(KeyError):
            pki.extensions("regional", "to-regional-server")

    def test_noninteractive_issuance_never_reads_ca_keys_or_runs_openssl(self):
        with patch.object(pki.sys.stdin, "isatty", return_value=False), patch.object(pki, "run") as run:
            with self.assertRaises(ValueError):
                pki.issue(Path("/nonexistent"), Path("/out"), Path("/roots"))
            run.assert_not_called()

    def test_preparation_does_not_overwrite_existing_material(self):
        with tempfile.TemporaryDirectory() as temp:
            parent = Path(temp)
            parent.chmod(0o700)
            output = parent / "existing"
            output.mkdir(mode=0o700)
            key = output / "operator.key"
            key.write_text("preserve")
            with patch.object(pki, "tool") as tool:
                with self.assertRaises(ValueError):
                    pki.prepare("principal", output)
                tool.assert_not_called()
            self.assertEqual(key.read_text(), "preserve")


class CertificateProfilesTest(unittest.TestCase):
    def setUp(self):
        self.openssl = shutil.which("openssl")
        self.assertIsNotNone(self.openssl, "Existing OpenSSL is required for real certificate checks")
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.ca = self.base / "ca"
        self.ca.mkdir()
        self.target = self.base / "issued"
        self.target.mkdir()
        self.run_ssl("genpkey", "-algorithm", "ED25519", "-out", str(self.ca / "root.key"))
        self.run_ssl(
            "req", "-new", "-x509", "-key", str(self.ca / "root.key"),
            "-subj", "/CN=DISPOSABLE TEST ROOT", "-days", "365",
            "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-out", str(self.ca / "root.crt"),
        )
        self.key = self.base / "leaf.key"
        self.csr = self.base / "leaf.csr"
        self.run_ssl("genpkey", "-algorithm", "ED25519", "-out", str(self.key))
        self.run_ssl(
            "req", "-new", "-key", str(self.key), "-subj", "/CN=UNTRUSTED CSR NAME",
            "-addext", "subjectAltName=IP:203.0.113.99",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-out", str(self.csr),
        )

    def run_ssl(self, *args):
        return pki.run([self.openssl] + list(args))

    def test_server_has_exact_fixed_san_and_does_not_copy_csr_privileges(self):
        cert = pki.sign_leaf(
            self.openssl, self.csr, self.ca, self.target, "principal", "to-regional-server",
        )
        text = self.run_ssl("x509", "-in", str(cert), "-noout", "-text").decode()
        self.assertIn("CA:FALSE", text)
        self.assertNotIn("CA:TRUE", text)
        self.assertNotIn("203.0.113.99", text)
        self.assertNotIn("UNTRUSTED CSR NAME", text)
        wrong_san = subprocess.run([
            self.openssl, "verify", "-CAfile", str(self.ca / "root.crt"),
            "-verify_ip", "10.254.240.1", str(cert),
        ], capture_output=True)
        self.assertNotEqual(wrong_san.returncode, 0)

    def test_client_has_only_client_purpose_and_separate_backend_identity(self):
        cert = pki.sign_leaf(
            self.openssl, self.csr, self.ca, self.target, "regional", "backend-client",
        )
        text = self.run_ssl("x509", "-in", str(cert), "-noout", "-text").decode()
        self.assertIn("regional/backend-client", text)
        self.assertNotIn("TLS Web Server Authentication", text)

    def test_other_host_root_is_not_trusted(self):
        cert = pki.sign_leaf(
            self.openssl, self.csr, self.ca, self.target, "principal", "backend-server",
        )
        other_key = self.base / "other.key"
        other_root = self.base / "other.crt"
        self.run_ssl("genpkey", "-algorithm", "ED25519", "-out", str(other_key))
        self.run_ssl(
            "req", "-new", "-x509", "-key", str(other_key), "-subj", "/CN=OTHER TEST HOST ROOT",
            "-days", "365", "-addext", "basicConstraints=critical,CA:TRUE",
            "-out", str(other_root),
        )
        wrong_root = subprocess.run([
            self.openssl, "verify", "-CAfile", str(other_root), str(cert),
        ], capture_output=True)
        self.assertNotEqual(wrong_root.returncode, 0)


class PublicCertificatePlacementTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.identities = self.base / "identities"
        self.issued = self.base / "public"
        self.signing = self.base / "signing"
        self.ca = self.base / "ca"
        for directory in (self.identities, self.issued, self.signing, self.ca):
            directory.mkdir(mode=0o700)
        pki.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(self.ca / "root.key")])
        pki.run([
            "openssl", "req", "-new", "-x509", "-key", str(self.ca / "root.key"),
            "-days", "365", "-subj", "/CN=DISPOSABLE PLACEMENT TEST ROOT",
            "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-out", str(self.ca / "root.crt"),
        ])
        (self.issued / "root.crt").write_bytes((self.ca / "root.crt").read_bytes())
        manifest = {"role": "regional", "identities": {}}
        self.original_keys = {}
        for name in pki.profiles("regional"):
            key = self.identities / (name + ".key")
            csr = self.identities / (name + ".csr")
            pki.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(key)])
            key.chmod(0o600)
            pki.run(["openssl", "req", "-new", "-key", str(key), "-subj", "/CN=TEST LEAF", "-out", str(csr)])
            cert = pki.sign_leaf("openssl", csr, self.ca, self.signing, "regional", name)
            (self.issued / cert.name).write_bytes(cert.read_bytes())
            public = pki.run(["openssl", "pkey", "-in", str(key), "-pubout", "-outform", "DER"])
            manifest["identities"][name] = {"public_key_sha256": hashlib.sha256(public).hexdigest()}
            self.original_keys[name] = key.read_bytes()
        (self.identities / "public-csrs.json").write_text(json.dumps(manifest))
        self.write_checksums()
        raw = pki.run(["openssl", "x509", "-in", str(self.issued / "root.crt"), "-noout", "-fingerprint", "-sha256"])
        self.fingerprint = raw.decode().strip().split("=", 1)[1]

    def write_checksums(self):
        (self.issued / "SHA256SUMS").write_text("".join(
            hashlib.sha256(file.read_bytes()).hexdigest() + "  " + file.name + "\n"
            for file in sorted(self.issued.glob("*.crt"))
        ))

    def local_crypto_tool(self, args, directory, data=None, issued=None, read_only=False):
        self.assertTrue(read_only, "Placement must mount existing keys read-only")
        mapped = [
            arg.replace("/pki/", str(directory) + "/").replace("/issued/", str(issued) + "/")
            for arg in args
        ]
        return pki.run(["openssl"] + mapped, data)

    def place(self, fingerprint=None):
        with patch.object(pki, "tool", side_effect=self.local_crypto_tool), patch("builtins.print"):
            pki.install_certificates("regional", self.issued, self.identities, fingerprint or self.fingerprint)

    def test_places_only_public_certificates_preserves_keys_and_refuses_second_install(self):
        self.place()
        for name, content in self.original_keys.items():
            self.assertEqual((self.identities / (name + ".key")).read_bytes(), content)
            self.assertEqual((self.identities / (name + ".crt")).stat().st_mode & 0o777, 0o600)
        with self.assertRaises(ValueError):
            self.place()

    def test_wrong_root_pin_publishes_nothing(self):
        with self.assertRaises(ValueError):
            self.place("00" * 32)
        self.assertFalse(list(self.identities.glob("*.crt")))
        self.assertFalse((self.identities / "SHA256SUMS").exists())

    def test_late_wrong_certificate_causes_no_partial_placement(self):
        (self.issued / "backend-server.crt").write_bytes((self.issued / "caller-client.crt").read_bytes())
        self.write_checksums()
        with self.assertRaises(ValueError):
            self.place()
        self.assertFalse(list(self.identities.glob("*.crt")))
        self.assertFalse((self.identities / "SHA256SUMS").exists())


if __name__ == "__main__":
    unittest.main()
