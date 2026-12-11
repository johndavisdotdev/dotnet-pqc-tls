Test-only PKI for tls_shim and the PqcHttp tests. Private keys are unencrypted and public: never trust this root
outside tests. Valid for ten years from generation (2026-12-07); regenerate with the pqc CLI (see git history).

- root.crt.pem / root.key.pem               SQIsign-V root CA
- server.crt.pem / server.key.pem           SQIsign-I, CN=localhost, SAN DNS:localhost IP:127.0.0.1 IP:::1, serverAuth
- server.fullchain.pem                      server certificate + root
- client.crt.pem / client.key.pem           SQIsign-I, CN=pqctls-test-client, clientAuth
- client.fullchain.pem                      client certificate + root
- untrusted-root.crt.pem                    an unrelated root, for negative tests
- qruov-root.crt.pem / qruov-root.key.pem   QR-UOV-V root CA, CN=pqctls test QR-UOV root (2026-12-08)
- qruov-server.crt.pem / .key.pem           QR-UOV-III, issued by qruov-root, CN=localhost, same SANs, serverAuth
- mixed-server.crt.pem / .key.pem           QR-UOV-I, issued by the SQIsign-V root, CN=localhost, same SANs, serverAuth
