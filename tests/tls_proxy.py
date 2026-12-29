#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

"""Ephemeral loopback TLS terminator used by the TLS integration tests."""

import argparse
import socket
import socketserver
import ssl
import sys
import threading


class ProxyServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            tls = self.server.context.wrap_socket(
                self.request, server_side=True, do_handshake_on_connect=False)
        except (OSError, ssl.SSLError):
            self.request.close()
            return
        try:
            tls.do_handshake()
        except (OSError, ssl.SSLError):
            # Flush the fatal alert with a FIN and drain pending client input.
            # Closing with unread data would send a TCP RST on Linux, which can
            # discard the alert before the peer reads it.
            descriptor = tls.detach()
            raw = socket.socket(fileno=descriptor)
            try:
                raw.shutdown(socket.SHUT_WR)
                raw.settimeout(0.5)
                while raw.recv(65536):
                    pass
            except OSError:
                pass
            finally:
                raw.close()
                tls.close()
            return
        try:
            backend = socket.create_connection(("127.0.0.1", self.server.backend_port))
        except OSError:
            tls.close()
            return

        def pump_response(source, sink):
            try:
                while True:
                    data = source.recv(65536)
                    if not data:
                        break
                    sink.sendall(data)
            except OSError:
                pass
            finally:
                try:
                    sink.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        def pump_request(target):
            pending = bytearray()
            headers_done = False
            try:
                while True:
                    data = tls.recv(65536)
                    if not data:
                        break
                    if headers_done:
                        target.sendall(data)
                        continue
                    pending.extend(data)
                    end = pending.find(b"\r\n\r\n")
                    if end < 0:
                        if len(pending) > 65536:
                            return
                        continue
                    head = bytes(pending[:end]).split(b"\r\n")
                    rewritten = [head[0]]
                    for line in head[1:]:
                        if line.lower().startswith(b"host:"):
                            rewritten.append(
                                f"Host: 127.0.0.1:{self.server.backend_port}".encode()
                            )
                        else:
                            rewritten.append(line)
                    target.sendall(b"\r\n".join(rewritten) + b"\r\n\r\n")
                    if end + 4 < len(pending):
                        target.sendall(bytes(pending[end + 4:]))
                    pending.clear()
                    headers_done = True
            except OSError:
                pass
            finally:
                try:
                    target.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        reader = threading.Thread(target=pump_response, args=(backend, tls), daemon=True)
        reader.start()
        pump_request(backend)
        reader.join(timeout=60)
        for connection in (backend, tls):
            try:
                connection.close()
            except OSError:
                pass


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cert", required=True)
    parser.add_argument("--key", required=True)
    parser.add_argument("--client-ca")
    parser.add_argument("--backend-port", required=True, type=int)
    args = parser.parse_args()

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(args.cert, args.key)
    if args.client_ca:
        context.verify_mode = ssl.CERT_REQUIRED
        context.load_verify_locations(args.client_ca)

    with ProxyServer(("127.0.0.1", 0), Handler) as server:
        server.context = context
        server.backend_port = args.backend_port
        print(f"TLS proxy listening on 127.0.0.1:{server.server_address[1]}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    sys.exit(main())
