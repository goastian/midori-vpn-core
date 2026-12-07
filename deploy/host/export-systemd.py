#!/usr/bin/env python3
"""Export validated Quadlet input into ordinary services for Podman 4.9.

Run on the administrative build machine with modern Quadlet, not on production.
The target host needs only systemd, Podman and the included shell health helper.
"""
import argparse
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


def manifest(directory):
    files = []
    for path in directory.rglob("*"):
        if path.is_symlink():
            raise ValueError("bundle must not contain symlinks")
        if path.is_file() and path != directory / "SHA256SUMS":
            files.append(path)
    return "".join(
        f"{hashlib.sha256(path.read_bytes()).hexdigest()}  ./{path.relative_to(directory).as_posix()}\n"
        for path in sorted(files, key=lambda p: os.fsencode(p.relative_to(directory).as_posix()))
    )


def convert(text, helper):
    # Quadlet 6 adds this optional user helper, which is absent on Podman 4.9.
    text = "\n".join(
        line for line in text.splitlines()
        if line not in (
            "Wants=podman-user-wait-network-online.service",
            "After=podman-user-wait-network-online.service",
        )
        and not line.startswith("SourcePath=")
    ) + "\n"
    if "--sdnotify=healthy" in text:
        name = re.search(r"^ContainerName=([a-zA-Z0-9_.-]+)$", text, re.MULTILINE)
        if not name:
            raise ValueError("healthy container requires an explicit safe ContainerName")
        text = text.replace("--sdnotify=healthy", "--sdnotify=conmon --health-on-failure=kill")
        # Conmon readiness alone is insufficient: dependencies wait until this
        # bounded post-start health gate completes. Runtime health failure kills
        # the container so the existing systemd restart policy can recover it.
        text += f"\n[Service]\nExecStartPost={helper} {name[1]}\n"
    return text.replace("/usr/bin/podman ", "/usr/bin/podman --cgroup-manager=systemd ")


def export(source, output, runtime, generator):
    if source.is_symlink() or source.stat().st_mode & 0o777 != 0o700:
        raise ValueError("source bundle must be a private real directory (0700)")
    if (source / "SHA256SUMS").read_text() != manifest(source):
        raise ValueError("source bundle checksum manifest does not match")
    if (not runtime.is_absolute() or ".." in runtime.parts
            or not re.fullmatch(r"/[A-Za-z0-9_./-]+", str(runtime))):
        raise ValueError("runtime directory must be an absolute safe path")
    if output.exists() or output.is_symlink():
        raise ValueError("output already exists; refusing to replace it")
    helper = Path(__file__).with_name("wait-container-health.sh")
    output.mkdir(mode=0o700)
    # A failure leaves only a non-installable partial bundle, never a success
    # manifest. Keep it for inspection; do not silently delete operator files.
    for scope in ("rootless", "rootful"):
        inputs = source / scope
        if not inputs.is_dir() or inputs.is_symlink():
            raise ValueError(f"missing real {scope} source directory")
        target = output / scope
        target.mkdir(mode=0o700)
        for kind in ("env", "config"):
            if (inputs / kind).exists():
                shutil.copytree(inputs / kind, target / kind)
        if not any(inputs.glob("*.container")):
            continue
        with tempfile.TemporaryDirectory(prefix="midorivpn-systemd-", dir=output) as temp:
            generated = Path(temp)
            command = [str(generator)]
            if scope == "rootless":
                command.append("-user")
            command.append(str(generated))
            subprocess.run(command, env={**os.environ, "QUADLET_UNIT_DIRS": str(inputs)}, check=True)
            services = sorted(generated.glob("*.service"))
            if not services:
                raise ValueError(f"generator produced no {scope} services")
            for service in services:
                for env_path in re.findall(r"^EnvironmentFile=(.+)$", service.read_text(), re.MULTILINE):
                    if not env_path.startswith(str(runtime) + "/env/"):
                        raise ValueError("runtime directory differs from rendered environment paths")
                # Both scopes use the helper beside their installed services.
                (target / service.name).write_text(convert(service.read_text(), runtime / helper.name))
        shutil.copyfile(helper, target / helper.name)
    public_provisioning = {
        "rootless/config/grafana-datasource.yml",
        "rootless/config/grafana-dashboard-provider.yml",
        "rootless/config/midori-vpn-dashboard.json",
    }
    for path in output.rglob("*"):
        if path.is_file():
            if path.name == helper.name:
                path.chmod(0o700)
            elif path.relative_to(output).as_posix() in public_provisioning:
                # Public config must remain readable by Grafana's non-root
                # container UID. Its host directories still stay mode 0700.
                path.chmod(0o644)
            else:
                path.chmod(0o600)
        elif path.is_dir():
            path.chmod(0o700)
    (output / "SHA256SUMS").write_text(manifest(output))
    (output / "SHA256SUMS").chmod(0o600)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--runtime-dir", required=True, type=Path,
                        help="same destination path used with render-quadlets.sh")
    parser.add_argument("--generator", type=Path, default=Path("/usr/libexec/podman/quadlet"))
    args = parser.parse_args()
    os.umask(0o077)
    export(args.bundle.absolute(), args.output_dir.absolute(), args.runtime_dir, args.generator)
    print(f"Exported plain systemd services: {args.output_dir}")


if __name__ == "__main__":
    main()
