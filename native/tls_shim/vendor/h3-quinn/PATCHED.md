# h3-quinn 0.0.10, patched

A copy of h3-quinn 0.0.10 from crates.io (the latest release), used through `[patch.crates-io]` in
`tls_shim/Cargo.toml`. Changes, each marked `PATCH (tls_shim)`, all in `src/lib.rs`:

- `RecvStream::stop_sending` and `RecvStream::recv_id` no longer `unwrap()` the inner `quinn::RecvStream`. While a
  read is pending, `poll_data` has moved that stream into its read future, and h3 can return from a read without
  finishing it (for example when the connection fails, or a frame does not decode). Aborting the response body
  afterwards (`pqc_stream_abort_read`, which sends STOP_SENDING) then panicked in a runtime task, so the stream's
  trailers were never failed. Now the stream id is kept from construction, and a STOP_SENDING requested while the
  stream is lent out is sent as soon as `poll_data` gets it back. If the `RecvStream` is dropped first, quinn stops
  the stream itself on drop, with error code 0.

Drop this copy once an h3-quinn release stops unwrapping there.
