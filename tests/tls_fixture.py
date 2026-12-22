#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

"""Generate ephemeral TLS certificates for the loopback test fixtures."""

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

CERT_DAYS = "3650"
CA_SUBJECT = "/CN=CamoAI Test Root CA"
SERVER_SUBJECT = "/CN=localhost"
CLIENT_SUBJECT = "/CN=camoai-client"
CA_EXTENSIONS = """basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
"""
SERVER_EXTENSIONS = """basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost,IP:127.0.0.1
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
"""
CLIENT_EXTENSIONS = """basicConstraints=CA:FALSE
keyUsage=digitalSignature
extendedKeyUsage=clientAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
"""


def _openssl(*arguments):
    executable = os.environ.get("OPENSSL") or shutil.which("openssl")
    if not executable:
        raise RuntimeError("openssl executable not found")
    subprocess.run([executable, *arguments], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def generate(directory):
    """Write a CA, localhost server and client key pair into directory."""
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    paths = {
        name: directory / name
        for name in ("ca.pem", "ca.key", "server.pem", "server.key",
                     "client.pem", "client.key")
    }

    def request(prefix, subject):
        csr = directory / f"{prefix}.csr"
        _openssl("req", "-new", "-newkey", "rsa:2048", "-nodes",
                 "-keyout", str(paths[f"{prefix}.key"]), "-out", str(csr),
                 "-subj", subject)
        return csr

    def sign(prefix, csr, extensions, serial, self_signed=False):
        extfile = directory / f"{prefix}.ext"
        extfile.write_text(extensions, encoding="utf-8")
        try:
            authority = (["-signkey", str(paths[f"{prefix}.key"])] if self_signed
                         else ["-CA", str(paths["ca.pem"]),
                               "-CAkey", str(paths["ca.key"])])
            _openssl("x509", "-req", "-in", str(csr), *authority,
                     "-set_serial", serial, "-out", str(paths[f"{prefix}.pem"]),
                     "-days", CERT_DAYS, "-extfile", str(extfile))
        finally:
            extfile.unlink(missing_ok=True)
            csr.unlink(missing_ok=True)

    sign("ca", request("ca", CA_SUBJECT), CA_EXTENSIONS, "1", self_signed=True)
    sign("server", request("server", SERVER_SUBJECT), SERVER_EXTENSIONS, "2")
    sign("client", request("client", CLIENT_SUBJECT), CLIENT_EXTENSIONS, "3")
    for key in (paths["ca.key"], paths["server.key"], paths["client.key"]):
        key.chmod(0o600)
    return paths


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("directory")
    args = parser.parse_args()
    paths = generate(args.directory)
    print(json.dumps({name: str(path) for name, path in paths.items()}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
