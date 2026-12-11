# h3 0.0.8, patched

A copy of h3 0.0.8 from crates.io, used through `[patch.crates-io]` in `tls_shim/Cargo.toml` so that the HTTP/3
client can open WebTransport (draft-02) sessions, which Kestrel implements. Changes, each marked `PATCH (tls_shim)`:

- `src/client/builder.rs`: `Builder::enable_webtransport` and `Builder::max_webtransport_sessions`. h3 0.0.8 keeps
  these settings crate-private on the client, so a client cannot advertise WebTransport.
- `src/config.rs`: with WebTransport enabled, SETTINGS also carries the draft HTTP datagram identifier 0xffd277
  (`H3_SETTING_ENABLE_DATAGRAM_CHROME_SPECIFIC`, already defined by h3 but never sent). Kestrel reads datagram support
  from that identifier only, and refuses sessions (H3_SETTINGS_ERROR) when it differs from its own.
- `src/client/connection.rs`: with WebTransport enabled, the driver no longer treats a server-initiated
  bidirectional stream as a connection error (RFC 9114 6.1 allows them once an extension negotiates them); it leaves
  them unaccepted, for the WebTransport session to take from the QUIC connection.
- `Cargo.toml`: `[lints.rust] warnings = "allow"`, since the warnings are upstream's.

Drop this copy once an h3 release lets a client negotiate WebTransport.
