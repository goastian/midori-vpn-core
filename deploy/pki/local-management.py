#!/usr/bin/env python3
"""Prepare host-local Ed25519 CSRs; operator-only issuance with separate CAs.

Compatible with Python 3.6. No service activation.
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
ROLES = ("principal", "regional")


def profiles(role):
    if role not in ROLES:
        raise ValueError("Unknown host role")
    result = {
        "caller-client": ("client", None),
        "to-principal-server": ("server", "10.254.240.1"),
        "backend-client": ("client", None),
        "backend-server": ("server", "127.0.0.1"),
    }
    if role == "principal":
        result["to-regional-server"] = ("server", "10.254.240.2")
    return result


def extensions(role, name):
    purpose, address = profiles(role)[name]
    san = "URI:spiffe://vpn.astian.org/local-management/{}/{}".format(role, name)
    if address:
        san = "IP:{},".format(address) + san
    return (
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature\n"
        "extendedKeyUsage=critical,{}Auth\n"
        "subjectKeyIdentifier=hash\n"
        "authorityKeyIdentifier=keyid,issuer\n"
        "subjectAltName={}\n"
    ).format(purpose, san)


def private_directory(path):
    if path.is_symlink() or not path.is_dir() or path.stat().st_mode & 0o777 != 0o700:
        raise ValueError("Expected an existing real directory with mode 0700")


def fresh_directory(path):
    if not path.is_absolute() or path.exists() or path.is_symlink():
        raise ValueError("Refusing non-absolute or existing output path")
    private_directory(path.parent)
    path.mkdir(mode=0o700)


def run(command, data=None):
    return subprocess.run(
        command, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        check=True,
    ).stdout


def open_terminal(path="/dev/tty"):
    # Buffered read/write streams require seeking; real terminals cannot seek.
    return open(path, "rb+", buffering=0)


def tool(args, directory, data=None, issued=None, read_only=False):
    command = [
        "podman", "run", "--rm", "-i", "--network=none", "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "-v", "{}:/pki:{}Z".format(directory, "ro," if read_only else ""),
    ]
    if issued is not None:
        command += ["-v", "{}:/issued:ro,Z".format(issued)]
    command += ["--entrypoint=openssl", TOOL_IMAGE] + args
    return run(command, data)


def prepare(role, output):
    fresh_directory(output)
    public = {}
    for name in profiles(role):
        tool(["genpkey", "-algorithm", "ED25519", "-out", "/pki/{}.key".format(name)], output)
        (output / (name + ".key")).chmod(0o600)
        tool([
            "req", "-new", "-key", "/pki/{}.key".format(name),
            "-subj", "/O=Astian/CN=MidoriVPN local {} {}".format(role, name),
            "-out", "/pki/{}.csr".format(name),
        ], output)
        csr = output / (name + ".csr")
        csr.chmod(0o600)
        tool(["req", "-in", "/pki/{}.csr".format(name), "-verify", "-noout"], output)
        text = tool(["req", "-in", "/pki/{}.csr".format(name), "-noout", "-text"], output)
        if b"Public Key Algorithm: ED25519" not in text:
            raise ValueError("Unexpected CSR key algorithm")
        public_key = tool(["req", "-in", "/pki/{}.csr".format(name), "-noout", "-pubkey"], output)
        public_der = tool(["pkey", "-pubin", "-outform", "DER"], output, public_key)
        public[name] = {
            "csr_sha256": hashlib.sha256(csr.read_bytes()).hexdigest(),
            "public_key_sha256": hashlib.sha256(public_der).hexdigest(),
            "purpose": profiles(role)[name][0],
            "server_ip_san": profiles(role)[name][1],
        }
    if len({value["public_key_sha256"] for value in public.values()}) != len(public):
        raise ValueError("Endpoint keys must be distinct")
    manifest = output / "public-csrs.json"
    manifest.write_text(json.dumps({"role": role, "identities": public}, indent=2) + "\n")
    manifest.chmod(0o600)
    for path in output.iterdir():
        if path.is_symlink() or path.stat().st_mode & 0o777 != 0o600:
            raise ValueError("Unexpected output permissions")
    print("Prepared {} host-local keys/verified public CSRs for {}; no CA, listener or trust changed.".format(len(public), role))


def verify_leaf(openssl, root, certificate, purpose, address):
    run([openssl, "verify", "-purpose", "ssl" + purpose, "-CAfile", str(root), str(certificate)])
    if address:
        run([openssl, "verify", "-verify_ip", address, "-CAfile", str(root), str(certificate)])
    opposite = "client" if purpose == "server" else "server"
    wrong = subprocess.run(
        [openssl, "verify", "-purpose", "ssl" + opposite, "-CAfile", str(root), str(certificate)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    if wrong.returncode == 0:
        raise ValueError("Certificate unexpectedly permits the opposite purpose")
    run([openssl, "x509", "-in", str(certificate), "-noout", "-checkend", "604800"])


def sign_leaf(openssl, csr, ca, target, role, name, terminal=None):
    purpose, address = profiles(role)[name]
    ext = target / (name + ".ext")
    ext.write_text(extensions(role, name))
    certificate = target / (name + ".crt")
    subprocess.run([
        openssl, "x509", "-req", "-in", str(csr),
        "-subj", "/O=Astian/CN=MidoriVPN local {} {}".format(role, name),
        "-CA", str(ca / "root.crt"), "-CAkey", str(ca / "root.key"),
        "-set_serial", "0x" + secrets.token_hex(19),
        "-days", "30", "-copy_extensions", "none", "-extfile", str(ext),
        "-out", str(certificate),
    ], stdin=terminal, stdout=subprocess.PIPE,
        stderr=terminal if terminal else subprocess.PIPE, check=True)
    verify_leaf(openssl, ca / "root.crt", certificate, purpose, address)
    return certificate


def install_certificates(role, issued, directory, fingerprint):
    private_directory(issued)
    private_directory(directory)
    if directory.stat().st_uid != os.geteuid():
        raise ValueError("Run as the dedicated identity owner")
    expected = {"root.crt"} | {name + ".crt" for name in profiles(role)}
    names = expected | {"SHA256SUMS"}
    if {path.name for path in issued.iterdir()} != names:
        raise ValueError("Stage only this host's public certificates and checksums")
    payloads = {}
    for name in names:
        source, destination = issued / name, directory / name
        if source.is_symlink() or not source.is_file() or source.stat().st_size > 65536:
            raise ValueError("Invalid public input file")
        if destination.exists() or destination.is_symlink():
            raise ValueError("Refusing to overwrite an existing certificate or manifest")
        payloads[name] = source.read_bytes()
    checksums = {}
    for line in payloads["SHA256SUMS"].decode().splitlines():
        digest, name = line.split("  ", 1)
        if name not in expected or name in checksums:
            raise ValueError("Unexpected checksum inventory")
        checksums[name] = digest
    if set(checksums) != expected or any(
        hashlib.sha256(payloads[name]).hexdigest() != digest
        for name, digest in checksums.items()
    ):
        raise ValueError("Certificate checksum mismatch")

    def check(args):
        return tool(args, directory, issued=issued, read_only=True)

    actual = check(["x509", "-in", "/issued/root.crt", "-noout", "-fingerprint", "-sha256"])
    actual = actual.decode().strip().split("=", 1)[1].replace(":", "").upper()
    normalized = fingerprint.replace(":", "").upper()
    if len(normalized) != 64 or actual != normalized:
        raise ValueError("Host root differs from the reviewed fingerprint")
    check(["verify", "-check_ss_sig", "-CAfile", "/issued/root.crt", "/issued/root.crt"])
    check(["x509", "-in", "/issued/root.crt", "-noout", "-checkend", "2592000"])
    root_text = check(["x509", "-in", "/issued/root.crt", "-noout", "-text"])
    if b"CA:TRUE, pathlen:0" not in root_text or b"ED25519" not in root_text:
        raise ValueError("Unexpected local CA constraints/algorithm")
    manifest = json.loads((directory / "public-csrs.json").read_text())
    if manifest["role"] != role or set(manifest["identities"]) != set(profiles(role)):
        raise ValueError("Existing host identity inventory differs")
    for name, (purpose, address) in profiles(role).items():
        certificate = "/issued/" + name + ".crt"
        key = directory / (name + ".key")
        if key.is_symlink() or not key.is_file() or key.stat().st_mode & 0o777 != 0o600 or key.stat().st_uid != os.geteuid():
            raise ValueError("Invalid existing host private key")
        public_key = check(["pkey", "-in", "/pki/" + name + ".key", "-pubout", "-outform", "DER"])
        cert_public = check(["x509", "-in", certificate, "-noout", "-pubkey"])
        cert_public = tool(
            ["pkey", "-pubin", "-outform", "DER"], directory, cert_public, read_only=True,
        )
        if public_key != cert_public or hashlib.sha256(public_key).hexdigest() != manifest["identities"][name]["public_key_sha256"]:
            raise ValueError("Certificate does not match the existing host key/manifest")
        check(["verify", "-purpose", "ssl" + purpose, "-CAfile", "/issued/root.crt", certificate])
        opposite = "client" if purpose == "server" else "server"
        try:
            check(["verify", "-purpose", "ssl" + opposite, "-CAfile", "/issued/root.crt", certificate])
        except subprocess.CalledProcessError as error:
            if b"unsuitable certificate purpose" not in error.stderr:
                raise
        else:
            raise ValueError("Opposite certificate purpose unexpectedly accepted")
        if address:
            check(["verify", "-verify_ip", address, "-CAfile", "/issued/root.crt", certificate])
        check(["x509", "-in", certificate, "-noout", "-checkend", "604800"])
        san = check(["x509", "-in", certificate, "-noout", "-ext", "subjectAltName"])
        expected_san = ("IP Address:" + address + ", " if address else "")
        expected_san += "URI:spiffe://vpn.astian.org/local-management/" + role + "/" + name
        if san.decode().splitlines()[1].strip() != expected_san:
            raise ValueError("Certificate SAN differs from the exact identity profile")
        text = check(["x509", "-in", certificate, "-noout", "-text"])
        if b"CA:FALSE" not in text or b"ED25519" not in text:
            raise ValueError("Unexpected leaf constraints/algorithm")
    # Publish public files only after every identity has passed preflight.
    for name, content in payloads.items():
        fd = os.open(directory / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as file:
            file.write(content)
    print("Placed {} public certificates; all existing keys unchanged. No active trust/listener modified.".format(len(expected)))


def issue(csrs, output, roots, openssl="openssl"):
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise ValueError("Run from your own local interactive terminal; never send passwords to the agent")
    if not csrs.is_absolute() or csrs.is_symlink() or not csrs.is_dir():
        raise ValueError("Expected a real absolute public CSR directory")
    # Check all public requests before creating any CA or asking for a password.
    for role in ROLES:
        manifest_path = csrs / role / "public-csrs.json"
        if manifest_path.is_symlink() or not manifest_path.is_file():
            raise ValueError("Missing public CSR manifest")
        manifest = json.loads(manifest_path.read_text())
        if manifest["role"] != role or set(manifest["identities"]) != set(profiles(role)):
            raise ValueError("CSR manifest role/identity inventory differs")
        for name in profiles(role):
            csr = csrs / role / (name + ".csr")
            if csr.is_symlink() or not csr.is_file() or csr.stat().st_size > 65536:
                raise ValueError("Missing/invalid public CSR")
            if hashlib.sha256(csr.read_bytes()).hexdigest() != manifest["identities"][name]["csr_sha256"]:
                raise ValueError("CSR differs from host-generated manifest")
            run([openssl, "req", "-in", str(csr), "-verify", "-noout"])
            if b"Public Key Algorithm: ED25519" not in run([openssl, "req", "-in", str(csr), "-noout", "-text"]):
                raise ValueError("Expected an Ed25519 CSR")
    # Validate both fresh destinations before creating either.
    for path in (output, roots):
        if not path.is_absolute() or path.exists() or path.is_symlink():
            raise ValueError("Existing/non-absolute destination; preserve and inspect partial work")
        private_directory(path.parent)
    if output == roots or output in roots.parents or roots in output.parents:
        raise ValueError("Public output and private CA directories must be separate")
    print("Creates TWO NEW encrypted Ed25519 CAs, scoped separately to principal/regional.")
    print("Roots: 365 days, pathlen 0. Leaves: 30 days, fixed SAN/EKU; CSR extensions ignored.")
    print("Only public certificates may return to hosts. Back up encrypted roots before activation.")
    print("No PQ root, public PKI, observability trust or running service is modified.")
    if input("Type CREATE-LOCAL-CAS to continue: ") != "CREATE-LOCAL-CAS":
        raise ValueError("Cancelled")
    with open_terminal() as terminal:
        fresh_directory(roots)
        fresh_directory(output)
        for role in ROLES:
            ca = roots / role
            ca.mkdir(mode=0o700)
            target = output / role
            target.mkdir(mode=0o700)
            key = ca / "root.key"
            root = ca / "root.crt"
            subprocess.run([
                openssl, "genpkey", "-algorithm", "ED25519", "-aes-256-cbc", "-out", str(key),
            ], stdin=terminal, check=True)
            key.chmod(0o600)
            if b"-----BEGIN ENCRYPTED PRIVATE KEY-----" not in key.read_bytes():
                raise ValueError("CA private key is not encrypted")
            subprocess.run([
                openssl, "req", "-new", "-x509", "-key", str(key), "-days", "365",
                "-subj", "/O=Astian/CN=MidoriVPN {} Local Management Root 2026".format(role),
                "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                "-addext", "subjectKeyIdentifier=hash", "-out", str(root),
            ], stdin=terminal, check=True)
            root.chmod(0o600)
            run([openssl, "verify", "-check_ss_sig", "-CAfile", str(root), str(root)])
            (target / "root.crt").write_bytes(root.read_bytes())
            for name in profiles(role):
                sign_leaf(openssl, csrs / role / (name + ".csr"), ca, target, role, name, terminal)
            for file in target.iterdir():
                file.chmod(0o600)
            sums = "".join(
                "{}  {}\n".format(hashlib.sha256(p.read_bytes()).hexdigest(), p.name)
                for p in sorted(target.glob("*.crt"))
            )
            (target / "SHA256SUMS").write_text(sums)
            (target / "SHA256SUMS").chmod(0o600)
            info = run([openssl, "x509", "-in", str(root), "-noout", "-fingerprint", "-sha256", "-dates"])
            (ca / "public-info.txt").write_bytes(info)
            (ca / "public-info.txt").chmod(0o600)
    print("Public certificates issued. No trust installed. Never export roots/*/root.key.")


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command")
    host = commands.add_parser("prepare")
    host.add_argument("--role", choices=ROLES, required=True)
    host.add_argument("--output-dir", type=Path, required=True)
    operator = commands.add_parser("issue")
    operator.add_argument("--csr-dir", type=Path, required=True)
    operator.add_argument("--output-dir", type=Path, required=True)
    operator.add_argument("--roots-dir", type=Path, required=True)
    placement = commands.add_parser("install")
    placement.add_argument("--role", choices=ROLES, required=True)
    placement.add_argument("--issued-dir", type=Path, required=True)
    placement.add_argument("--identity-dir", type=Path, required=True)
    placement.add_argument("--expected-root-sha256", required=True)
    args = parser.parse_args()
    if args.command == "prepare":
        prepare(args.role, args.output_dir)
    elif args.command == "issue":
        issue(args.csr_dir, args.output_dir, args.roots_dir)
    elif args.command == "install":
        install_certificates(args.role, args.issued_dir, args.identity_dir, args.expected_root_sha256)
    else:
        parser.error("Choose prepare or issue")
