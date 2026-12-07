#!/usr/bin/env python3
"""Disposable PQ interoperability lab. NEVER generates a production identity."""
import argparse
import os
from pathlib import Path
import secrets
import select
import socket
import subprocess


def run(*args, **kwargs):
    return subprocess.run(args, check=True, capture_output=True, text=True, **kwargs)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new private directory outside Git")
    args = parser.parse_args()
    output = args.output.resolve()
    repo = Path(__file__).resolve().parents[2]
    if output == repo or repo in output.parents:
        parser.error("lab keys must stay outside the repository")
    os.umask(0o077)
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    password = output / "LAB-ONLY-password.txt"
    password.write_text(secrets.token_urlsafe(48) + "\n")
    root_key, root = output / "root.key", output / "root.crt"
    leaf_key, leaf = output / "server.key", output / "server.crt"
    for key in (root_key, leaf_key):
        run("openssl", "genpkey", "-algorithm", "ML-DSA-87",
            "-aes-256-cbc", "-pass", f"file:{password}", "-out", str(key))
    run("openssl", "req", "-new", "-x509", "-key", str(root_key),
        "-passin", f"file:{password}", "-days", "2",
        "-subj", "/O=Astian LAB ONLY/CN=DISPOSABLE PQ TEST ROOT",
        "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-out", str(root))
    csr = output / "server.csr"
    run("openssl", "req", "-new", "-key", str(leaf_key),
        "-passin", f"file:{password}", "-subj", "/CN=localhost LAB ONLY",
        "-out", str(csr))
    extensions = output / "server.ext"
    extensions.write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n"
        "subjectAltName=DNS:localhost,IP:127.0.0.1\n"
    )
    run("openssl", "x509", "-req", "-in", str(csr), "-CA", str(root),
        "-CAkey", str(root_key), "-passin", f"file:{password}",
        "-set_serial", str(secrets.randbits(159) or 1), "-days", "1",
        "-extfile", str(extensions), "-out", str(leaf))
    client_key, client_cert = output / "client.key", output / "client.crt"
    run("openssl", "genpkey", "-algorithm", "ML-DSA-87", "-aes-256-cbc",
        "-pass", f"file:{password}", "-out", str(client_key))
    run("openssl", "req", "-new", "-key", str(client_key),
        "-passin", f"file:{password}", "-subj", "/CN=Astian LAB CLIENT ONLY",
        "-out", str(output / "client.csr"))
    (output / "client.ext").write_text(
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
        "extendedKeyUsage=clientAuth\n"
        "subjectAltName=URI:spiffe://astian/lab/client\n"
    )
    run("openssl", "x509", "-req", "-in", str(output / "client.csr"),
        "-CA", str(root), "-CAkey", str(root_key),
        "-passin", f"file:{password}", "-set_serial", str(secrets.randbits(159) or 1),
        "-days", "1", "-extfile", str(output / "client.ext"), "-out", str(client_cert))
    run("openssl", "verify", "-purpose", "sslclient", "-CAfile", str(root), str(client_cert))
    verification = run("openssl", "verify", "-purpose", "sslserver",
                       "-CAfile", str(root), str(leaf)).stdout
    # Reserve an available loopback port; readiness comes from s_server output.
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    server = subprocess.Popen([
        "openssl", "s_server", "-accept", f"127.0.0.1:{port}",
        "-cert", str(leaf), "-key", str(leaf_key), "-pass", f"file:{password}",
        "-tls1_3", "-groups", "X25519MLKEM768",
        "-ciphersuites", "TLS_AES_256_GCM_SHA384", "-www", "-naccept", "1",
    ], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=0)
    try:
        while True:
            ready, _, _ = select.select([server.stdout], [], [], 10)
            if not ready:
                raise RuntimeError("TLS lab server did not become ready")
            line = server.stdout.readline()
            if not line:
                raise RuntimeError("TLS lab server exited before readiness")
            if b"ACCEPT" in line:
                break
        client = run(
            "openssl", "s_client", "-connect", f"127.0.0.1:{port}",
            "-servername", "localhost", "-verify_hostname", "localhost",
            "-verify_return_error", "-CAfile", str(root), "-tls1_3",
            "-groups", "X25519MLKEM768", "-ciphersuites", "TLS_AES_256_GCM_SHA384",
            input="GET / HTTP/1.0\r\n\r\n", timeout=20,
        )
        transcript = client.stdout + client.stderr
        (output / "tls-transcript.txt").write_text(transcript)
        if "TLS_AES_256_GCM_SHA384" not in transcript or "X25519MLKEM768" not in transcript:
            raise RuntimeError("requested cipher/group not confirmed in transcript")
    finally:
        if server.poll() is None:
            server.terminate()
        try:
            server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait()
        server.stdout.close()
    print(verification.strip())
    print(f"LAB ONLY: ML-DSA-87 chain; TLS 1.3 / X25519MLKEM768 / AES-256-GCM verified")
    print(f"Private disposable artifacts: {output}")


if __name__ == "__main__":
    main()
