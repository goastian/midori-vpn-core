import importlib.util
from pathlib import Path
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location(
    "export_systemd", Path(__file__).with_name("export-systemd.py")
)
EXPORT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(EXPORT)


class ExportTests(unittest.TestCase):
    def test_health_readiness_is_preserved(self):
        text = (
            "[X-Container]\nContainerName=midorivpn-core\n"
            "[Service]\nExecStart=/usr/bin/podman run --sdnotify=healthy image\n"
            "Restart=always\n"
            "[Unit]\nWants=podman-user-wait-network-online.service\n"
            "After=podman-user-wait-network-online.service\nSourcePath=/build/source\n"
        )
        result = EXPORT.convert(text, Path("/private/wait-container-health.sh"))
        self.assertIn("--sdnotify=conmon --health-on-failure=kill", result)
        self.assertIn("ExecStartPost=/private/wait-container-health.sh midorivpn-core", result)
        self.assertIn("Restart=always", result)
        self.assertNotIn("podman-user-wait-network-online", result)
        self.assertNotIn("SourcePath=", result)

    def test_oneshot_exit_status_is_not_hidden(self):
        text = "[Service]\nType=oneshot\nExecStart=/usr/bin/podman run --sdnotify=ignore image\n"
        self.assertEqual(
            EXPORT.convert(text, Path("/unused")),
            text.replace("/usr/bin/podman ", "/usr/bin/podman --cgroup-manager=systemd "),
        )

    def test_health_without_explicit_identity_is_rejected(self):
        with self.assertRaises(ValueError):
            EXPORT.convert("ExecStart=podman run --sdnotify=healthy image", Path("/unused"))

    def test_manifest_rejects_symlinks(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            (directory / "outside").symlink_to("/etc/passwd")
            with self.assertRaises(ValueError):
                EXPORT.manifest(directory)

    def test_tampered_bundle_never_calls_generator(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "source"
            source.mkdir(mode=0o700)
            (source / "SHA256SUMS").write_text("")
            (source / "unexpected").write_text("corruption")
            with self.assertRaises(ValueError):
                EXPORT.export(source, Path(temp) / "out", Path("/private"), Path("/not-executable"))
            self.assertFalse((Path(temp) / "out").exists())

    def test_real_generator_produces_plain_services(self):
        with tempfile.TemporaryDirectory() as temp:
            source, output = Path(temp) / "source", Path(temp) / "output"
            runtime = output / "rootless"
            source.mkdir(mode=0o700)
            rootless = source / "rootless"
            rootless.mkdir(mode=0o700)
            (source / "rootful").mkdir(mode=0o700)
            (rootless / "env").mkdir(mode=0o700)
            (rootless / "env" / "core.env").write_text("SAFE_TEST=1\n")
            config = rootless / "config"
            config.mkdir(mode=0o700)
            public_files = ("grafana-datasource.yml", "grafana-dashboard-provider.yml", "midori-vpn-dashboard.json")
            for name in public_files:
                (config / name).write_text("public fixture only\n")
                (config / name).chmod(0o644)
            (config / "private-policy.sql").write_text("private fixture\n")
            (rootless / "midorivpn.pod").write_text("[Pod]\nPodName=midorivpn-test\nNetwork=none\n")
            (rootless / "midorivpn-core.container").write_text(
                "[Container]\nContainerName=midorivpn-test-core\n"
                "Image=localhost/midorivpn-test:1.0.0\nPod=midorivpn.pod\n"
                f"EnvironmentFile={runtime}/env/core.env\n"
                "ReadOnly=true\nNoNewPrivileges=true\nDropCapability=all\n"
                "HealthCmd=true\nNotify=healthy\n[Service]\nRestart=always\n"
            )
            (source / "SHA256SUMS").write_text(EXPORT.manifest(source))
            EXPORT.export(source, output, runtime, Path("/usr/libexec/podman/quadlet"))
            service = (runtime / "midorivpn-core.service").read_text()
            self.assertIn("--sdnotify=conmon", service)
            self.assertIn("ExecStartPost=", service)
            self.assertIn("--read-only", service)
            self.assertIn("--cap-drop all", service)
            self.assertNotIn("--sdnotify=healthy", service)
            self.assertTrue((runtime / "midorivpn-pod.service").is_file())
            for name in public_files:
                self.assertEqual((runtime / "config" / name).stat().st_mode & 0o777, 0o644)
            self.assertEqual((runtime / "config" / "private-policy.sql").stat().st_mode & 0o777, 0o600)
            self.assertEqual((runtime / "env" / "core.env").stat().st_mode & 0o777, 0o600)
            self.assertEqual((runtime / "config").stat().st_mode & 0o777, 0o700)
            self.assertEqual((output / "SHA256SUMS").read_text(), EXPORT.manifest(output))


if __name__ == "__main__":
    unittest.main()
