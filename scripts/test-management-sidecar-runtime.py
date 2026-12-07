#!/usr/bin/env python3
"""Disposable local integration test, never a production or cross-host probe.

Requires prebuilt sidecar and probe images. No published ports; network=none.
All keys below are disposable test keys, never production credentials.
"""
import argparse
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import uuid

ROOT = Path(__file__).resolve().parents[1]


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


fixture = module("sidecar_fixture", ROOT / "deploy/host/test_render_management_sidecars.py")
pki = module("local_pki", ROOT / "deploy/pki/local-management.py")


def run(args, **kwargs):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kwargs).stdout


def openssl(*args):
    return run(["openssl"] + list(map(str, args)))


def certificates(base):
    local, pq, ca = base / "local", base / "pq", base / "signing"
    for folder in (local, pq, ca):
        folder.mkdir(mode=0o700)
    for name, algorithm, destination in (("local", "ED25519", local), ("pq", "ML-DSA-87", pq)):
        key, root = ca / (name + ".key"), destination / "root.crt"
        openssl("genpkey", "-algorithm", algorithm, "-out", key)
        openssl("req", "-new", "-x509", "-key", key, "-days", "365",
                "-subj", "/CN=DISPOSABLE SIDECAR " + name,
                "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-out", root)
    def leaf(destination, name, algorithm, root_name, serial, usage, san):
        key, csr, cert = destination / (name + ".key"), ca / (name + ".csr"), destination / (name + ".crt")
        openssl("genpkey", "-algorithm", algorithm, "-out", key)
        openssl("req", "-new", "-key", key, "-subj", "/CN=DISPOSABLE " + name, "-out", csr)
        ext = ca / (name + ".ext")
        ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=" + usage + "\nsubjectAltName=" + san + "\n")
        openssl("x509", "-req", "-in", csr, "-CA", (local if root_name == "local" else pq) / "root.crt",
                "-CAkey", ca / (root_name + ".key"), "-set_serial", "0x" + serial,
                "-days", "30", "-copy_extensions", "none", "-extfile", ext, "-out", cert)
        key.chmod(0o600)
    for i, (name, (purpose, address)) in enumerate(pki.profiles("principal").items()):
        san = ("IP:" + address + "," if address else "") + "URI:spiffe://vpn.astian.org/local-management/principal/" + name
        leaf(local, name, "ED25519", "local", "11" if name == "caller-client" else format(48 + i, "X"), purpose + "Auth", san)
    leaf(local, "bad-caller", "ED25519", "local", "12", "clientAuth", "URI:spiffe://vpn.astian.org/local-management/principal/caller-client")
    leaf(local, "bad-backend", "ED25519", "local", "99", "clientAuth", "URI:spiffe://vpn.astian.org/local-management/principal/caller-client")
    leaf(pq, "principal-server", "ML-DSA-87", "pq", "44", "serverAuth", "IP:10.254.240.1")
    leaf(pq, "principal-client", "ML-DSA-87", "pq", "55", "clientAuth", "URI:spiffe://vpn.astian.org/management/principal/client")
    return local


def test(sidecar_image, probe_image):
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="management-sidecar-", dir="/tmp/opencode") as temp:
        base = Path(temp)
        local = certificates(base)
        cfg = fixture.settings(base=base)
        cfg["MANAGEMENT_PQ_SIDECAR_IMAGE"] = sidecar_image
        generated = base / "rendered"
        generated.mkdir(mode=0o700)
        (generated / "config").mkdir(mode=0o700)
        fixture.sidecars.render(cfg, generated, Path("/runtime"))
        probe = base / "probe"
        probe.mkdir(mode=0o700)
        (probe / "LAB_ONLY").write_text("disposable-management-sidecar-test\n")
        run(["podman", "run", "--rm", "--network=none", "--read-only", "--cap-drop=ALL",
             "--security-opt=no-new-privileges", "-v", str(probe) + ":/probe:Z",
             probe_image, "-mode", "init", "-dir", "/probe"])
        pod = "management-sidecar-test-" + uuid.uuid4().hex[:10]
        backend, sidecar = pod + "-backend", pod + "-nginx"
        def mounts(mapping):
            result = []
            for source, target in mapping:
                result += ["-v", str(source) + ":" + target + ":ro,z"]
            return result
        common = ["--pod", pod, "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
                  "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=32m"]
        marker = [(probe / "LAB_ONLY", "/probe/LAB_ONLY")]
        backend_mounts = marker + [(probe / "node.pub", "/probe/node.pub"), (local / "root.crt", "/probe/local-root.crt")]
        backend_mounts += [(local / name, "/probe/" + name) for name in ("backend-server.crt", "backend-server.key")]
        unit = (generated / "midorivpn-management-pq.container").read_text()
        sidecar_mounts = []
        for line in unit.splitlines():
            if line.startswith("Volume="):
                source, target, _ = line[7:].split(":")
                if target == "/etc/nginx/midorivpn-management.conf":
                    source = generated / "config/management-pq.conf"
                sidecar_mounts.append((Path(source), target))
        def start_sidecar(bad_backend=False):
            selected = [(local / ("bad-backend" + path.suffix), target) if bad_backend and target in
                        ("/local/backend-client.crt", "/local/backend-client.key") else (path, target)
                        for path, target in sidecar_mounts]
            run(["podman", "run", "-d", "--name", sidecar] + common + mounts(selected) +
                ["--health-cmd", "wget -q -O /dev/null http://127.0.0.1:24447/livez",
                 "--health-interval=1s", sidecar_image])
            try:
                run(["podman", "wait", "--condition=healthy", sidecar], timeout=30)
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
                diagnostic = subprocess.run(["podman", "logs", sidecar], check=True,
                                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT).stdout.decode()
                raise RuntimeError("Sidecar readiness failed: " + diagnostic) from error
        def check(expected=None, bad_caller=False):
            caller = "bad-caller" if bad_caller else "caller-client"
            selected = marker + [
                (probe / "node.key", "/probe/node.key"), (local / "root.crt", "/probe/local-root.crt"),
                (local / (caller + ".crt"), "/probe/local-client.crt"), (local / (caller + ".key"), "/probe/local-client.key"),
            ]
            result = subprocess.run(["podman", "run", "--rm"] + common + mounts(selected) +
                                    [probe_image, "-mode", "check-management", "-dir", "/probe"],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=45)
            if expected:
                if result.returncode == 0 or ("HTTP " + str(expected) + ", expected 200").encode() not in result.stderr:
                    raise RuntimeError("Negative case did not fail at its intended HTTP boundary: " + result.stderr.decode())
                print("PASS expected HTTP " + str(expected))
            else:
                if result.returncode:
                    raise RuntimeError(result.stderr.decode())
                print(result.stdout.decode().strip())
        run(["podman", "pod", "create", "--name", pod, "--network=none", "--infra-image=registry.k8s.io/pause:3.10.1"])
        try:
            run(["podman", "run", "-d", "--name", backend] + common + mounts(backend_mounts) +
                ["--health-cmd", "test -s /tmp/midorivpn-management-probe-ready", "--health-interval=1s",
                 probe_image, "-mode", "serve-management", "-dir", "/probe"])
            run(["podman", "wait", "--condition=healthy", backend], timeout=30)
            start_sidecar()
            check()
            check(403, bad_caller=True)
            run(["podman", "rm", "-f", sidecar])
            start_sidecar(bad_backend=True)
            check(502)
            run(["podman", "rm", "-f", sidecar])
            start_sidecar()
            check()
            run(["podman", "rm", "-f", backend])
            check(502)
        finally:
            run(["podman", "pod", "rm", "-f", pod])
    print("PASS isolated local sidecar/backend integration; no cross-host/PQ-hop or real WireGuard acceptance claimed.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sidecar-image", required=True)
    parser.add_argument("--probe-image", required=True)
    args = parser.parse_args()
    test(args.sidecar_image, args.probe_image)
