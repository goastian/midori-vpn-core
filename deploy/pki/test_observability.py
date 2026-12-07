import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("observability", Path(__file__).with_name("observability.py"))
pki = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pki)


class ObservabilityPKITest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.csrs = self.base / "csr"
        self.csrs.mkdir(mode=0o700)
        for role, profiles in pki.PROFILES.items():
            directory = self.csrs / role
            directory.mkdir(mode=0o700)
            identities = {}
            for name in profiles:
                key, csr = directory / (name + ".key"), directory / (name + ".csr")
                pki.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(key)])
                pki.run(["openssl", "req", "-new", "-key", str(key), "-subj", "/CN=test", "-out", str(csr)])
                # Endpoint private keys are deliberately NOT part of the public CSR directory.
                key.rename(self.base / (role + "-" + name + ".key"))
                identities[name] = hashlib.sha256(csr.read_bytes()).hexdigest()
            (directory / "public-csrs.json").write_text(json.dumps({"role": role, "identities": identities}))

    def test_valid_public_requests(self):
        pki.validate_csrs(self.csrs)

    def test_modified_request_rejected(self):
        with (self.csrs / "regional/server.csr").open("a") as file:
            file.write("\n")
        with self.assertRaisesRegex(ValueError, "checksum"):
            pki.validate_csrs(self.csrs)

    def test_private_key_or_extra_file_rejected(self):
        (self.csrs / "regional/root.key").write_text("must never be exported")
        with self.assertRaisesRegex(ValueError, "exactly the public"):
            pki.validate_csrs(self.csrs)

    def test_symlink_rejected(self):
        csr = self.csrs / "regional/server.csr"
        csr.unlink()
        csr.symlink_to(self.csrs / "principal/server.csr")
        with self.assertRaisesRegex(ValueError, "Invalid public"):
            pki.validate_csrs(self.csrs)

    def test_existing_directory_not_replaced(self):
        with self.assertRaisesRegex(ValueError, "existing"):
            pki.fresh(self.csrs)

    def test_noninteractive_issuance_rejected_before_any_output(self):
        with patch.object(pki.sys.stdin, "isatty", return_value=False):
            with self.assertRaisesRegex(ValueError, "own local terminal"):
                pki.issue(self.csrs, self.base / "root", self.base / "issued")
        self.assertFalse((self.base / "root").exists())
        self.assertFalse((self.base / "issued").exists())

    def install_fixture(self, wrong_key=False, wrong_san=False):
        root_key, root = self.base / "root.key", self.base / "root.crt"
        pki.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(root_key)])
        pki.run(["openssl", "req", "-new", "-x509", "-key", str(root_key), "-days", "60",
                 "-subj", "/CN=disposable-test-CA", "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                 "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-out", str(root)])
        issued, keys = self.base / "issued", self.base / "keys"
        issued.mkdir(mode=0o700)
        keys.mkdir(mode=0o700)
        (issued / "root.crt").write_bytes(root.read_bytes())
        csr = self.csrs / "regional/server.csr"
        (keys / "server.csr").write_bytes(csr.read_bytes())
        (keys / "public-csrs.json").write_bytes((csr.parent / "public-csrs.json").read_bytes())
        (keys / "server.key").write_bytes((self.base / "regional-server.key").read_bytes())
        if wrong_key:
            (keys / "server.key").write_bytes((self.base / "principal-server.key").read_bytes())
        for path in keys.iterdir():
            path.chmod(0o600)
        ext = self.base / "leaf.ext"
        ext.write_text(pki.extensions("regional", "server").replace("10.254.240.2", "10.254.240.1") if wrong_san
                       else pki.extensions("regional", "server"))
        pki.run(["openssl", "x509", "-req", "-in", str(csr), "-CA", str(root), "-CAkey", str(root_key),
                 "-set_serial", "123", "-days", "30", "-copy_extensions", "none",
                 "-extfile", str(ext), "-out", str(issued / "server.crt")])
        (issued / "SHA256SUMS").write_text("".join(
            "{}  {}\n".format(hashlib.sha256(path.read_bytes()).hexdigest(), path.name) for path in sorted(issued.iterdir())))
        fingerprint = pki.run(["openssl", "x509", "-in", str(root), "-noout", "-fingerprint", "-sha256"]).decode().strip().split("=", 1)[1]

        def local_tool(args, directory, data=None, read_only=False, issued=None):
            # Replace only the container runner, not certificate validation.
            translated = [arg.replace("/pki/", str(directory) + "/").replace("/issued/", str(issued) + "/") for arg in args]
            return pki.run(["openssl"] + translated, data)

        return issued, keys, fingerprint, local_tool

    def test_install_real_certificates_matches_keys_and_is_nonoverwriting(self):
        issued, keys, fingerprint, runner = self.install_fixture()
        original = (keys / "server.key").read_bytes()
        with patch.object(pki, "tool", side_effect=runner):
            pki.install("regional", issued, keys, fingerprint)
            with self.assertRaisesRegex(ValueError, "overwrite"):
                pki.install("regional", issued, keys, fingerprint)
        self.assertEqual(original, (keys / "server.key").read_bytes())
        self.assertEqual((keys / "server.crt").stat().st_mode & 0o777, 0o600)

    def test_install_wrong_key_refused_before_publication(self):
        issued, keys, fingerprint, runner = self.install_fixture(wrong_key=True)
        with patch.object(pki, "tool", side_effect=runner):
            with self.assertRaisesRegex(ValueError, "endpoint key"):
                pki.install("regional", issued, keys, fingerprint)
        self.assertFalse((keys / "root.crt").exists())

    def test_install_wrong_san_refused_before_publication(self):
        issued, keys, fingerprint, runner = self.install_fixture(wrong_san=True)
        with patch.object(pki, "tool", side_effect=runner):
            with self.assertRaisesRegex(ValueError, "SAN differs"):
                pki.install("regional", issued, keys, fingerprint)
        self.assertFalse((keys / "root.crt").exists())

    def test_install_wrong_root_refused(self):
        issued, keys, _, runner = self.install_fixture()
        with patch.object(pki, "tool", side_effect=runner):
            with self.assertRaisesRegex(ValueError, "fingerprint"):
                pki.install("regional", issued, keys, "A" * 64)
        self.assertFalse((keys / "root.crt").exists())

    def test_real_leaf_purposes_sans_and_wrong_identities(self):
        # Unencrypted CA exists only inside this disposable test directory.
        root_key, root = self.base / "test-ca.key", self.base / "test-ca.crt"
        pki.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(root_key)])
        pki.run(["openssl", "req", "-new", "-x509", "-key", str(root_key), "-days", "1",
                 "-subj", "/CN=disposable-test-CA", "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                 "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-out", str(root)])
        for role, profiles in pki.PROFILES.items():
            for name, (purpose, san) in profiles.items():
                with self.subTest(role=role, name=name):
                    ext, cert = self.base / "leaf.ext", self.base / "leaf.crt"
                    ext.write_text(pki.extensions(role, name))
                    pki.run(["openssl", "x509", "-req", "-in", str(self.csrs / role / (name + ".csr")),
                             "-CA", str(root), "-CAkey", str(root_key), "-set_serial", "123",
                             "-days", "1", "-copy_extensions", "none", "-extfile", str(ext), "-out", str(cert)])
                    pki.run(["openssl", "verify", "-purpose", "ssl" + purpose, "-CAfile", str(root), str(cert)])
                    opposite = "sslclient" if purpose == "server" else "sslserver"
                    with self.assertRaises(subprocess.CalledProcessError):
                        pki.run(["openssl", "verify", "-purpose", opposite, "-CAfile", str(root), str(cert)])
                    san_text = pki.run(["openssl", "x509", "-in", str(cert), "-noout", "-ext", "subjectAltName"])
                    expected = san.replace("IP:", "IP Address:")
                    self.assertEqual(san_text.decode().splitlines()[1].strip(), expected)
                    if purpose == "server":
                        option = "-verify_hostname" if san.startswith("DNS:") else "-verify_ip"
                        pki.run(["openssl", "verify", option, san.split(":", 1)[1], "-CAfile", str(root), str(cert)])
                        wrong = "wrong.invalid" if san.startswith("DNS:") else "10.254.240.1"
                        with self.assertRaises(subprocess.CalledProcessError):
                            pki.run(["openssl", "verify", option, wrong, "-CAfile", str(root), str(cert)])


if __name__ == "__main__":
    os.umask(0o077)
    unittest.main()
