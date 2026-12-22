# TLS test fixtures

The certificates and private keys are generated at test runtime in a temporary
directory by `tests/tls_fixture.py` using the `openssl` CLI. No key material is
stored in this repository. The fixture is used only by local loopback tests and
must never be used outside tests.

`tests/tls_proxy.py` terminates TLS for integration tests that exercise a
secure provider hop. The generated files are:

- `ca.pem` / `ca.key` — throwaway test root that signs both certificates.
- `server.pem` / `server.key` — localhost server certificate with
  `SAN: DNS:localhost, IP:127.0.0.1`.
- `client.pem` / `client.key` — client certificate for mutual TLS on the
  provider hop.

All certificates expire after 10 years. Generating the three RSA-2048 key pairs
and signing both leaf certificates takes roughly 0.15 seconds on a development
machine.
