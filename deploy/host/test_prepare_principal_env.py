import base64
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location(
    "prepare_principal", Path(__file__).with_name("prepare-principal-env.py"),
)
prepare = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(prepare)


class PreparePrincipalTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.root.chmod(0o700)
        self.auth = self.root / "auth.env"
        self.auth.write_text("".join(f"{k}={v}\n" for k, v in prepare.EXPECTED_AUTH.items()))
        self.auth.chmod(0o600)
        self.output = self.root / "staged"

    def test_stages_private_incomplete_environment_without_activation(self):
        with patch.object(prepare, "generate_identity", return_value=("seed", "public")), patch("builtins.print"):
            prepare.stage(self.auth, self.output)
        self.assertEqual(self.output.stat().st_mode & 0o777, 0o700)
        env = self.output / "principal.env.staged"
        self.assertEqual(env.stat().st_mode & 0o777, 0o600)
        self.assertIn("INCOMPLETE STAGING ONLY", env.read_text())
        status = json.loads((self.output / "readiness.json").read_text())
        self.assertEqual(status["status"], "blocked-not-activated")
        self.assertIn("management", status["pending"])
        self.assertIn("key_recovery", status["pending"])
        self.assertFalse((self.output / "principal.env").exists())
        rendered = self.root / "rendered"
        result = subprocess.run([
            "bash", str(Path(__file__).with_name("render-quadlets.sh")),
            "--env-file", str(env), "--output-dir", str(rendered),
        ], capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("missing required environment value", result.stderr)
        self.assertFalse(rendered.exists())

    def test_wrong_provider_is_rejected_before_generating_keys(self):
        self.auth.write_text(self.auth.read_text().replace("midori-vpn/", "legacy/"))
        with patch.object(prepare, "generate_identity") as generate:
            with self.assertRaises(ValueError):
                prepare.stage(self.auth, self.output)
            generate.assert_not_called()
        self.assertFalse(self.output.exists())

    def test_duplicate_key_is_rejected(self):
        self.auth.write_text(self.auth.read_text() + "PUBLIC_BASE_URL=https://vpn.astian.org\n")
        with self.assertRaises(ValueError):
            prepare.load_auth(self.auth)

    def test_symlink_and_public_input_are_rejected(self):
        link = self.root / "link.env"
        link.symlink_to(self.auth)
        with self.assertRaises(ValueError):
            prepare.load_auth(link)
        self.auth.chmod(0o644)
        with self.assertRaises(ValueError):
            prepare.load_auth(self.auth)

    def test_existing_output_is_never_overwritten(self):
        self.output.mkdir()
        sentinel = self.output / "operator-file"
        sentinel.write_text("keep")
        with self.assertRaises(ValueError):
            prepare.stage(self.auth, self.output)
        self.assertEqual(sentinel.read_text(), "keep")

    def test_secret_formats_role_separation_and_no_insecure_fallback(self):
        values = prepare.build_values(prepare.EXPECTED_AUTH, "seed", "public")
        self.assertEqual(len(base64.b64decode(values["CONTROL_DATA_ENCRYPTION_KEY"], validate=True)), 32)
        passwords = [value for key, value in values.items() if key.endswith("_PASSWORD")]
        self.assertEqual(len(passwords), len(set(passwords)))
        self.assertTrue(all(len(value) == 64 for value in passwords))
        roles = [values[key] for key in (
            "POSTGRES_ADMIN_USER", "POSTGRES_OWNER_ROLE", "POSTGRES_MIGRATOR_USER",
            "POSTGRES_RUNTIME_USER", "POSTGRES_BACKUP_USER", "PGBOUNCER_ADMIN_USER",
        )]
        self.assertEqual(len(roles), len(set(roles)))
        self.assertEqual(values["AUTHENTIK_CLIENT_SECRET"], "")
        self.assertEqual(values["CORE_TLS_SKIP_VERIFY"], "false")
        self.assertEqual(values["CORE_ALLOW_INSECURE_HTTP"], "false")
        self.assertNotIn("MANAGEMENT_TLS_CA", values)
        self.assertNotIn("ASTIAN_PAYMENT_INTERNAL_TOKEN", values)
        self.assertNotIn("DATABASE_URL", values)

    def test_identity_tool_invocation_supports_host_python_36(self):
        private = bytes.fromhex("302e020100300506032b657004220420") + bytes(range(32))
        public = bytes.fromhex("302a300506032b6570032100") + bytes(range(32, 64))
        responses = [
            subprocess.CompletedProcess([], 0, stdout=private, stderr=b""),
            subprocess.CompletedProcess([], 0, stdout=public, stderr=b""),
        ]
        with patch.object(prepare.subprocess, "run", side_effect=responses) as run:
            seed, key = prepare.generate_identity()
        self.assertEqual(base64.urlsafe_b64decode(seed + "="), private[-32:])
        self.assertEqual(base64.urlsafe_b64decode(key + "="), public[-32:])
        for call in run.call_args_list:
            self.assertNotIn("capture_output", call.kwargs)
            self.assertEqual(call.kwargs["stdout"], subprocess.PIPE)
            self.assertEqual(call.kwargs["stderr"], subprocess.PIPE)
            self.assertIn("--network=none", call.args[0])


if __name__ == "__main__":
    unittest.main()
