#!/usr/bin/env python3
"""Host-local observability keys and operator-only offline CA issuance.

Endpoint keys never leave their host. CA passwords are entered into the
operator's terminal, never through the agent or environment variables.
Compatible with production Python 3.6.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys

TOOL_IMAGE = "localhost/astian-pq-openssl:3.5.10"
CLIENT_URI = "spiffe://midorivpn/observability/prometheus"
PROFILES = {
    "principal": {
        "server": ("server", "DNS:midorivpn-core"),
        "prometheus": ("client", "URI:" + CLIENT_URI),
    },
    "regional": {"server": ("server", "IP:10.254.240.2")},
}


def private_directory(path):
    if path.is_symlink() or not path.is_dir() or path.stat().st_mode & 0o777 != 0o700:
        raise ValueError("Expected a real private 0700 directory")


def fresh(path):
    if not path.is_absolute() or path.exists() or path.is_symlink():
        raise ValueError("Refusing an existing or relative destination")
    private_directory(path.parent)
    path.mkdir(mode=0o700)


def run(command, data=None):
    return subprocess.run(command, input=data, check=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout


def tool(args, directory, data=None, read_only=False, issued=None):
    command = [
        "podman", "run", "--rm", "-i", "--network=none", "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "-v", "{}:/pki:{}Z".format(directory, "ro," if read_only else ""),
    ]
    if issued is not None:
        command += ["-v", "{}:/issued:ro,Z".format(issued)]
    return run(command + ["--entrypoint=openssl", TOOL_IMAGE] + args, data)


def extensions(role, name):
    purpose, san = PROFILES[role][name]
    return (
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature\n"
        "extendedKeyUsage=critical,{}Auth\n"
        "subjectKeyIdentifier=hash\n"
        "authorityKeyIdentifier=keyid,issuer\n"
        "subjectAltName={}\n"
    ).format(purpose, san)


def prepare(role, directory):
    fresh(directory)
    identities = {}
    for name in PROFILES[role]:
        tool(["genpkey", "-algorithm", "ED25519", "-out", "/pki/" + name + ".key"], directory)
        (directory / (name + ".key")).chmod(0o600)
        tool(["req", "-new", "-key", "/pki/" + name + ".key",
              "-subj", "/O=Astian/CN=MidoriVPN observability {} {}".format(role, name),
              "-out", "/pki/" + name + ".csr"], directory)
        csr = directory / (name + ".csr")
        csr.chmod(0o600)
        tool(["req", "-in", "/pki/" + name + ".csr", "-verify", "-noout"], directory)
        identities[name] = hashlib.sha256(csr.read_bytes()).hexdigest()
    manifest = directory / "public-csrs.json"
    manifest.write_text(json.dumps({"role": role, "identities": identities}, indent=2) + "\n")
    manifest.chmod(0o600)
    print("Prepared host-local {} observability identities; no listener/trust changed.".format(role))


def validate_csrs(csrs, openssl="openssl"):
    """Only public requests are accepted; all requested extensions are ignored."""
    public_keys = set()
    for role in PROFILES:
        directory = csrs / role
        expected = {"public-csrs.json"} | {name + ".csr" for name in PROFILES[role]}
        if directory.is_symlink() or not directory.is_dir() or {p.name for p in directory.iterdir()} != expected:
            raise ValueError("Stage exactly the public CSR inventory for each host")
        for path in directory.iterdir():
            if path.is_symlink() or not path.is_file() or path.stat().st_size > 65536:
                raise ValueError("Invalid public CSR input")
        manifest = json.loads((directory / "public-csrs.json").read_text())
        if manifest["role"] != role or set(manifest["identities"]) != set(PROFILES[role]):
            raise ValueError("CSR role or inventory differs")
        for name in PROFILES[role]:
            csr = directory / (name + ".csr")
            if hashlib.sha256(csr.read_bytes()).hexdigest() != manifest["identities"][name]:
                raise ValueError("CSR checksum differs")
            run([openssl, "req", "-in", str(csr), "-verify", "-noout"])
            if b"Public Key Algorithm: ED25519" not in run([openssl, "req", "-in", str(csr), "-text", "-noout"]):
                raise ValueError("Only Ed25519 CSRs are accepted")
            public = run([openssl, "req", "-in", str(csr), "-pubkey", "-noout"])
            if public in public_keys:
                raise ValueError("Endpoint keys must be distinct")
            public_keys.add(public)


def issue(csrs, root, output):
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise ValueError("Run in your own local terminal; never send CA passwords to the agent")
    private_directory(csrs)
    validate_csrs(csrs)
    for path in (root, output):
        if not path.is_absolute() or path.exists() or path.is_symlink():
            raise ValueError("Preserve existing/partial destinations; refusing overwrite")
        private_directory(path.parent)
    if root == output or root in output.parents or output in root.parents:
        raise ValueError("Public output and private CA must be separate")
    print("New encrypted Ed25519 OBSERVABILITY CA only; root 365 days, leaves 30 days.")
    print("Existing management CA keys/trust are unchanged. Keep root.key/password local.")
    print("Operator owns independent CA recovery; endpoint keys remain on hosts.")
    if input("Type CREATE-OBSERVABILITY-CA to continue: ") != "CREATE-OBSERVABILITY-CA":
        raise ValueError("Cancelled")
    fresh(root)
    fresh(output)
    with open("/dev/tty", "rb+", buffering=0) as terminal:
        subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-aes-256-cbc",
                        "-out", str(root / "root.key")], stdin=terminal, check=True)
        (root / "root.key").chmod(0o600)
        if b"-----BEGIN ENCRYPTED PRIVATE KEY-----" not in (root / "root.key").read_bytes():
            raise ValueError("CA private key must be encrypted")
        subprocess.run([
            "openssl", "req", "-new", "-x509", "-key", str(root / "root.key"), "-days", "365",
            "-subj", "/O=Astian/CN=MidoriVPN Observability Root 2026",
            "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-addext", "subjectKeyIdentifier=hash", "-out", str(root / "root.crt"),
        ], stdin=terminal, check=True)
        (root / "root.crt").chmod(0o600)
        run(["openssl", "verify", "-check_ss_sig", "-CAfile", str(root / "root.crt"), str(root / "root.crt")])
        for role in PROFILES:
            target = output / role
            target.mkdir(mode=0o700)
            (target / "root.crt").write_bytes((root / "root.crt").read_bytes())
            for name, (purpose, san) in PROFILES[role].items():
                ext = target / (name + ".ext")
                ext.write_text(extensions(role, name))
                cert = target / (name + ".crt")
                subprocess.run([
                    "openssl", "x509", "-req", "-in", str(csrs / role / (name + ".csr")),
                    "-CA", str(root / "root.crt"), "-CAkey", str(root / "root.key"),
                    "-set_serial", "0x" + secrets.token_hex(19), "-days", "30",
                    "-copy_extensions", "none", "-extfile", str(ext), "-out", str(cert),
                ], stdin=terminal, check=True)
                run(["openssl", "verify", "-purpose", "ssl" + purpose,
                     "-CAfile", str(root / "root.crt"), str(cert)])
                if purpose == "server":
                    option = "-verify_hostname" if san.startswith("DNS:") else "-verify_ip"
                    run(["openssl", "verify", option, san.split(":", 1)[1],
                         "-CAfile", str(root / "root.crt"), str(cert)])
                ext.unlink()
            checksums = "".join("{}  {}\n".format(hashlib.sha256(p.read_bytes()).hexdigest(), p.name)
                                for p in sorted(target.iterdir()))
            (target / "SHA256SUMS").write_text(checksums)
            for path in target.iterdir():
                path.chmod(0o600)
    print("Public certificates ready at {}. No host trust or service activated.".format(output))


def install(role, issued, directory, fingerprint):
    private_directory(issued)
    private_directory(directory)
    if directory.stat().st_uid != os.geteuid():
        raise ValueError("Run as the dedicated endpoint-key owner")
    expected = {"root.crt"} | {name + ".crt" for name in PROFILES[role]}
    names = expected | {"SHA256SUMS"}
    if {p.name for p in issued.iterdir()} != names:
        raise ValueError("Stage exactly this host's public certificates")
    payloads = {}
    for name in names:
        path = issued / name
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 65536:
            raise ValueError("Invalid public certificate input")
        if (directory / name).exists() or (directory / name).is_symlink():
            raise ValueError("Refusing to overwrite existing certificates")
        payloads[name] = path.read_bytes()
    checksums = {}
    for line in payloads["SHA256SUMS"].decode().splitlines():
        digest, name = line.split("  ", 1)
        if name not in expected or name in checksums:
            raise ValueError("Invalid certificate checksum inventory")
        checksums[name] = digest
    if set(checksums) != expected or any(hashlib.sha256(payloads[n]).hexdigest() != h for n, h in checksums.items()):
        raise ValueError("Public certificate checksum differs")

    def check(args, data=None):
        return tool(args, directory, data, read_only=True, issued=issued)

    actual = check(["x509", "-in", "/issued/root.crt", "-noout", "-fingerprint", "-sha256"])
    actual = actual.decode().strip().split("=", 1)[1].replace(":", "").upper()
    if len(fingerprint.replace(":", "")) != 64 or actual != fingerprint.replace(":", "").upper():
        raise ValueError("Observability root fingerprint differs")
    check(["verify", "-check_ss_sig", "-CAfile", "/issued/root.crt", "/issued/root.crt"])
    check(["x509", "-in", "/issued/root.crt", "-noout", "-checkend", "2592000"])
    root_text = check(["x509", "-in", "/issued/root.crt", "-noout", "-text"])
    if b"CA:TRUE, pathlen:0" not in root_text or b"ED25519" not in root_text:
        raise ValueError("Unexpected observability CA constraints")
    manifest = json.loads((directory / "public-csrs.json").read_text())
    if manifest["role"] != role or set(manifest["identities"]) != set(PROFILES[role]):
        raise ValueError("Existing host CSR inventory differs")
    for name, (purpose, san) in PROFILES[role].items():
        key = directory / (name + ".key")
        csr = directory / (name + ".csr")
        for path in (key, csr):
            if path.is_symlink() or not path.is_file() or path.stat().st_uid != os.geteuid() or path.stat().st_mode & 0o777 != 0o600:
                raise ValueError("Invalid existing host key/CSR permissions")
        if hashlib.sha256(csr.read_bytes()).hexdigest() != manifest["identities"][name]:
            raise ValueError("Existing host CSR checksum differs")
        cert = "/issued/" + name + ".crt"
        public = check(["pkey", "-in", "/pki/" + name + ".key", "-pubout", "-outform", "DER"])
        cert_public = check(["x509", "-in", cert, "-pubkey", "-noout"])
        if public != check(["pkey", "-pubin", "-outform", "DER"], cert_public):
            raise ValueError("Certificate does not match the existing endpoint key")
        check(["verify", "-purpose", "ssl" + purpose, "-CAfile", "/issued/root.crt", cert])
        opposite = "sslclient" if purpose == "server" else "sslserver"
        try:
            check(["verify", "-purpose", opposite, "-CAfile", "/issued/root.crt", cert])
        except subprocess.CalledProcessError as error:
            if b"unsuitable certificate purpose" not in error.stderr:
                raise
        else:
            raise ValueError("Opposite certificate purpose accepted")
        check(["x509", "-in", cert, "-noout", "-checkend", "604800"])
        san_text = check(["x509", "-in", cert, "-noout", "-ext", "subjectAltName"])
        if san_text.decode().splitlines()[1].strip() != san.replace("IP:", "IP Address:"):
            raise ValueError("Certificate SAN differs from the fixed profile")
        text = check(["x509", "-in", cert, "-noout", "-text"])
        if b"CA:FALSE" not in text or b"ED25519" not in text:
            raise ValueError("Unexpected leaf constraints/algorithm")
    # Every certificate is preflighted before the first public file is placed.
    for name, content in payloads.items():
        fd = os.open(directory / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as file:
            file.write(content)
    print("Installed verified public {} observability certificates; keys/trust/services unchanged.".format(role))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action")
    prepare_parser = sub.add_parser("prepare")
    prepare_parser.add_argument("--role", required=True, choices=sorted(PROFILES))
    prepare_parser.add_argument("--output-dir", required=True, type=Path)
    issue_parser = sub.add_parser("issue")
    issue_parser.add_argument("--csr-dir", required=True, type=Path)
    issue_parser.add_argument("--root-dir", required=True, type=Path)
    issue_parser.add_argument("--output-dir", required=True, type=Path)
    install_parser = sub.add_parser("install")
    install_parser.add_argument("--role", required=True, choices=sorted(PROFILES))
    install_parser.add_argument("--issued-dir", required=True, type=Path)
    install_parser.add_argument("--key-dir", required=True, type=Path)
    install_parser.add_argument("--root-fingerprint", required=True)
    args = parser.parse_args()
    os.umask(0o077)
    if args.action == "prepare":
        prepare(args.role, args.output_dir)
    elif args.action == "issue":
        issue(args.csr_dir, args.root_dir, args.output_dir)
    elif args.action == "install":
        install(args.role, args.issued_dir, args.key_dir, args.root_fingerprint)
    else:
        parser.error("Choose prepare, issue or install")
