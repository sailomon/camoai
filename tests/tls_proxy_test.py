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


def client_context(certs, client_name="client"):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_verify_locations(cafile=str(certs["ca.pem"]))
    if client_name is not None:
        context.load_cert_chain(certfile=str(certs[f"{client_name}.pem"]),
                                keyfile=str(certs[f"{client_name}.key"]))
    return context


REJECTED_CLIENTS = (
    (None, {"TLSV13_ALERT_CERTIFICATE_REQUIRED",
            "SSLV3_ALERT_HANDSHAKE_FAILURE"}),
    ("wrong_ca_client", {"TLSV1_ALERT_UNKNOWN_CA"}),
    ("expired_client", {"SSLV3_ALERT_CERTIFICATE_EXPIRED"}),
    ("no_client_auth", {"SSLV3_ALERT_UNSUPPORTED_CERTIFICATE"}),
)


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
        with socket.create_connection(("127.0.0.1", port), timeout=60) as raw:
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
        thread.join(timeout=60)
        assert not thread.is_alive(), "Backend handler thread did not exit"
        assert received, "Backend did not receive the forwarded request"
        assert (f"Host: 127.0.0.1:{backend_port}\r\n").encode() in received[0]
    finally:
        process.terminate()
        process.wait(timeout=60)


def test_rejected_client_certificate(certs, client_name, expected_alerts):
    backend = socket.create_server(("127.0.0.1", 0))
    backend_port = backend.getsockname()[1]
    process, port = start_proxy(certs, backend_port)
    label = client_name or "no certificate"
    try:
        context = client_context(certs, client_name=client_name)
        failure = None
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=30) as raw:
                with context.wrap_socket(raw, server_hostname="localhost") as tls:
                    tls.sendall(
                        b"GET /ping HTTP/1.1\r\nHost: provider.example.test\r\n"
                        b"Connection: close\r\n\r\n")
                    tls.recv(4096)
        except ssl.SSLError as error:
            failure = error
        assert failure is not None, f"TLS proxy accepted client {label}"
        assert failure.reason in expected_alerts, (
            f"Unexpected TLS failure for client {label}: {failure!r}")
        ready, _, _ = select.select([backend], [], [], 3.0)
        if ready:
            connection, _ = backend.accept()
            connection.close()
            raise AssertionError(f"Backend was contacted for client {label}")
    finally:
        process.terminate()
        process.wait(timeout=60)
        backend.close()


def main():
    with tempfile.TemporaryDirectory(prefix="camoai-tls-") as directory:
        certs = generate(directory)
        test_mutual_tls_forwarding(certs)
        for client_name, expected_alerts in REJECTED_CLIENTS:
            test_rejected_client_certificate(
                certs, client_name, expected_alerts)
    print("TLS proxy test passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
