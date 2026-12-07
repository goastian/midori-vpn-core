#!/usr/bin/env python3
"""Probe the disposable nginx mTLS listener through an existing SSH tunnel."""
import argparse
import os
from pathlib import Path
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("lab_directory", type=Path)
    parser.add_argument("--connect", default="127.0.0.1:24443")
    args = parser.parse_args()
    host, port = args.connect.rsplit(":", 1)
    if host != "127.0.0.1" or not 1 <= int(port) <= 65535:
        parser.error("probe endpoint must be a loopback SSH tunnel")
    os.umask(0o077)
    lab = args.lab_directory.resolve()
    password = f"file:{lab}/LAB-ONLY-password.txt"
    subprocess.run([
        "openssl", "req", "-new", "-x509", "-key", str(lab / "client.key"),
        "-passin", password, "-days", "1", "-subj", "/CN=UNTRUSTED LAB CLIENT",
        "-out", str(lab / "untrusted-client.crt"),
    ], check=True, capture_output=True, timeout=15)
    base = [
        "openssl", "s_client", "-ign_eof", "-connect", args.connect,
        "-servername", "localhost", "-verify_hostname", "localhost",
        "-verify_return_error", "-CAfile", str(lab / "root.crt"),
    ]
    identity = ["-key", str(lab / "client.key"), "-pass", password]
    cases = [
        ("valid", ["-cert", str(lab / "client.crt")] + identity +
         ["-tls1_3", "-groups", "X25519MLKEM768",
          "-ciphersuites", "TLS_AES_256_GCM_SHA384"]),
        ("missing-client", ["-tls1_3"]),
        ("untrusted-client", ["-cert", str(lab / "untrusted-client.crt")] +
         identity + ["-tls1_3"]),
        ("tls12", ["-cert", str(lab / "client.crt")] + identity + ["-tls1_2"]),
    ]
    for name, options in cases:
        result = subprocess.run(
            base + options, input="GET / HTTP/1.0\r\nHost: localhost\r\n\r\n",
            text=True, capture_output=True, timeout=15,
        )
        output = result.stdout + result.stderr
        (lab / f"astian-{name}.txt").write_text(output)
        if name == "valid":
            passed = (result.returncode == 0 and "200 OK" in output and
                      "Astian disposable PQ mTLS lab" in output and
                      "X25519MLKEM768" in output and
                      "TLS_AES_256_GCM_SHA384" in output and
                      "Verify return code: 0 (ok)" in output)
        else:
            # nginx rejects missing/untrusted client identities with HTTP 400.
            # TLS 1.2 is rejected before HTTP; neither may reach the lab response.
            passed = ("200 OK" not in output and
                      (result.returncode != 0 or "400 Bad Request" in output))
        if not passed:
            raise RuntimeError(f"{name} failed; inspect private transcript in {lab}")
        print(f"{name}: PASS")


if __name__ == "__main__":
    main()
