#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

"""Exercise tests/tls_proxy.py with certificates generated at runtime."""

import select
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

from tls_fixture import generate

PROXY = Path(__file__).with_name("tls_proxy.py")


def start_proxy(certs, backend_port):
    process = subprocess.Popen(
        [sys.executable, str(PROXY),
         "--cert", str(certs["server.pem"]), "--key", str(certs["server.key"]),
         "--client-ca", str(certs["ca.pem"]),
         "--backend-port", str(backend_port)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    ready, _, _ = select.select([process.stdout], [], [], 20)
    if not ready:
        process.kill()
        raise AssertionError("TLS proxy did not start")
    line = process.stdout.readline().strip()
    prefix = "TLS proxy listening on 127.0.0.1:"
    if not line.startswith(prefix):
        process.kill()
        raise AssertionError(f"Unexpected TLS proxy output: {line!r}")
    return process, int(line[len(prefix):])


def client_context(certs, present_client_certificate=True):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_verify_locations(cafile=str(certs["ca.pem"]))
    if present_client_certificate:
        context.load_cert_chain(certfile=str(certs["client.pem"]),
                                keyfile=str(certs["client.key"]))
    return context


def test_mutual_tls_forwarding(certs):
    backend = socket.create_server(("127.0.0.1", 0))
    received = []
    backend_port = backend.getsockname()[1]

    def serve():
        connection, _ = backend.accept()
        with connection:
            request = bytearray()
            while b"\r\n\r\n" not in request:
                chunk = connection.recv(4096)
                if not chunk:
                    break
                request.extend(chunk)
            received.append(bytes(request))
            connection.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                b"Content-Length: 2\r\nConnection: close\r\n\r\nok")

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    process, port = start_proxy(certs, backend_port)
    try:
        context = client_context(certs)
        with socket.create_connection(("127.0.0.1", port), timeout=10) as raw:
            with context.wrap_socket(raw, server_hostname="localhost") as tls:
                tls.sendall(
                    b"GET /ping HTTP/1.1\r\nHost: provider.example.test\r\n"
                    b"Connection: close\r\n\r\n")
                response = bytearray()
                while True:
                    chunk = tls.recv(4096)
                    if not chunk:
                        break
                    response.extend(chunk)
        assert b"200 OK" in response and response.endswith(b"ok"), response
        thread.join(timeout=10)
        assert received, "Backend did not receive the forwarded request"
        assert (f"Host: 127.0.0.1:{backend_port}\r\n").encode() in received[0]
    finally:
        process.terminate()
        process.wait(timeout=10)


def test_missing_client_certificate_rejected(certs):
    backend = socket.create_server(("127.0.0.1", 0))
    backend.settimeout(0.5)
    backend_port = backend.getsockname()[1]
    process, port = start_proxy(certs, backend_port)
    try:
        context = client_context(certs, present_client_certificate=False)
        failed = False
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=10) as raw:
                with context.wrap_socket(raw, server_hostname="localhost") as tls:
                    tls.sendall(
                        b"GET /ping HTTP/1.1\r\nHost: provider.example.test\r\n"
                        b"Connection: close\r\n\r\n")
                    tls.recv(4096)
        except (ssl.SSLError, ConnectionError):
            failed = True
        assert failed, "TLS proxy accepted a client without a certificate"
        try:
            backend.accept().close()
            raise AssertionError("Backend was contacted without mutual TLS")
        except socket.timeout:
            pass
    finally:
        process.terminate()
        process.wait(timeout=10)
        backend.close()


def main():
    with tempfile.TemporaryDirectory(prefix="camoai-tls-") as directory:
        certs = generate(directory)
        test_mutual_tls_forwarding(certs)
        test_missing_client_certificate_rejected(certs)
    print("TLS proxy test passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
