/*
 * pqctls: post-quantum TLS 1.3 / HTTP for .NET (PqcTls.Native). C ABI of libpqctls.
 *
 * Policy: TLS 1.3 only; TLS_AES_256_GCM_SHA384; key exchange with one KEM per endpoint: HQC-256 by default, or
 * HQC-192, HQC-128 (private-use groups 0xFE43/0xFE42/0xFE41), ML-KEM-1024 or the X25519+HQC-256 hybrid (0xFE44);
 * SQIsign or QR-UOV certificates and CertificateVerify (private TLS SignatureScheme code points 0xFE11/0xFE12/0xFE13
 * for SQIsign and 0xFE21/0xFE22/0xFE23 for QR-UOV, levels I/III/V; a chain may mix them), validated against the
 * trust anchors given (no system roots).
 *
 * Conventions
 *  - Handles are opaque and released exactly once with their *_free function. Operations in flight hold their own
 *    reference: freeing never invalidates a pending operation (it may cancel it).
 *  - Synchronous functions return 0 or a negative PQC_E_* status; pqc_last_error() then gives the message
 *    (UTF-8, per thread).
 *  - Asynchronous functions invoke `callback` exactly once, on a runtime thread, possibly before they return.
 *    Buffers passed to them must stay valid and pinned until then. `data` is valid only during the callback; on
 *    failure (status < 0) it holds the UTF-8 error message.
 *  - Blobs are sequences of fields, each a little-endian uint32 length followed by that many bytes. Header blobs and
 *    connection-info blobs are sequences of (name, value) field pairs; certificate and ALPN blobs are one field each.
 */
#ifndef PQCTLS_H
#define PQCTLS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PQC_OK          0
#define PQC_E_IO       -1  /* I/O or other failure */
#define PQC_E_ABORTED  -2  /* cancelled by a local abort, close or free */
#define PQC_E_TLS      -3  /* handshake, certificate validation or policy failure */
#define PQC_E_CLOSED   -4  /* listener/connection closed; QUIC: aux = peer's application error code */
#define PQC_E_RESET    -5  /* peer reset the stream or stopped reading it; aux = application error code */
#define PQC_E_ARGUMENT -6
#define PQC_E_TIMEOUT  -7
#define PQC_E_PROTOCOL -8  /* HTTP protocol error, or the server lacks the required HTTP version */
#define PQC_E_CONNECT  -9  /* resolution failed, refused, unreachable */
#define PQC_E_INTERNAL -10

typedef void (*pqc_completion)(void* ctx, int64_t status, uint64_t aux, void* handle, const uint8_t* data, size_t len);

typedef struct pqc_tls_options {
    const uint8_t* trust_anchors;     size_t trust_anchors_length;     /* blob of DER certificates */
    const uint8_t* certificate_chain; size_t certificate_chain_length; /* blob of DER certificates, end-entity first */
    const uint8_t* private_key;       size_t private_key_length;       /* PKCS#8 DER (SQIsign or QR-UOV) */
    const uint8_t* alpn;              size_t alpn_length;              /* blob of protocol names (servers) */
    uint32_t client_auth;  /* servers: 0 none, 1 optional, 2 required */
    uint32_t timeout_ms;   /* handshake (servers) / connect (clients) timeout; 0 = 10 s */
    uint32_t insecure;     /* clients: 1 accepts any server certificate (the handshake signature is still checked) */
    uint32_t key_exchange; /* 0 HQC-256 (default), 1 HQC-192, 2 HQC-128, 3 ML-KEM-1024, 4 X25519+HQC-256; both ends must agree */
} pqc_tls_options;

typedef struct pqc_request {
    const uint8_t* method;  size_t method_length;
    const uint8_t* uri;     size_t uri_length;      /* absolute https URI */
    const uint8_t* headers; size_t headers_length;  /* header blob */
    uint32_t version;         /* 11, 20 or 30 */
    uint32_t version_policy;  /* 0 exact, 1 or lower (HTTP/3 falls back to TCP if QUIC cannot connect), 2 or higher */
    uint32_t has_body;        /* 1: write the body to the returned stream, then pqc_stream_finish */
} pqc_request;

/* Runtime */
int32_t pqc_init(const uint8_t* signature_directory, size_t length);  /* directory of libpqcsqisign_*, libpqcqruov_*; may be empty */
size_t  pqc_last_error(uint8_t* buffer, size_t length);             /* returns the full message length */

/* Streams: an HTTP exchange (client), a TLS connection (TCP server) or a QUIC stream. */
void     pqc_stream_read(const void* s, uint8_t* buffer, size_t length, pqc_completion cb, void* ctx);  /* status = bytes, 0 = end */
void     pqc_stream_write(const void* s, const uint8_t* buffer, size_t length, pqc_completion cb, void* ctx);
void     pqc_stream_finish(const void* s, const uint8_t* trailers, size_t trailers_length, pqc_completion cb, void* ctx);
void     pqc_stream_trailers(const void* s, pqc_completion cb, void* ctx);  /* status 1 + header blob, or 0 */
void     pqc_stream_abort_read(const void* s, uint64_t code);
void     pqc_stream_abort_write(const void* s, uint64_t code);
uint64_t pqc_stream_id(const void* s);
void     pqc_stream_free(const void* s);

/* HTTP client */
int32_t     pqc_client_new(const pqc_tls_options* options, const void** client);
/* Returns the exchange stream (null on invalid input, callback invoked with the error).
 * Completion: status = HTTP status, aux = version (10, 11, 20, 30), data = response header blob. */
const void* pqc_client_send(const void* client, const pqc_request* request, pqc_completion cb, void* ctx);
void        pqc_client_free(const void* client);

/* TLS over TCP server. Accept completion: handle = connection stream, data = info blob
 * (local, remote, protocol, alpn, sni, cipher_suite, key_exchange_group, peer_certificate...). */
int32_t pqc_tcp_listen(const pqc_tls_options* options, const uint8_t* address, size_t length, const void** listener);
void    pqc_tcp_accept(const void* listener, pqc_completion cb, void* ctx);
size_t  pqc_tcp_listener_address(const void* listener, uint8_t* buffer, size_t length);
void    pqc_tcp_listener_close(const void* listener);
void    pqc_tcp_listener_free(const void* listener);

/* QUIC server */
int32_t pqc_quic_listen(const pqc_tls_options* options, const uint8_t* address, size_t length, const void** listener);
void    pqc_quic_accept(const void* listener, pqc_completion cb, void* ctx);  /* handle = connection, data = info blob */
size_t  pqc_quic_listener_address(const void* listener, uint8_t* buffer, size_t length);
void    pqc_quic_listener_close(const void* listener);
void    pqc_quic_listener_free(const void* listener);
/* status 0 bidirectional / 1 unidirectional, aux = stream ID, handle = stream */
void    pqc_quic_connection_accept_stream(const void* connection, pqc_completion cb, void* ctx);
void    pqc_quic_connection_open_stream(const void* connection, uint32_t bidirectional, pqc_completion cb, void* ctx);
void    pqc_quic_connection_close(const void* connection, uint64_t code);
void    pqc_quic_connection_closed(const void* connection, pqc_completion cb, void* ctx);
void    pqc_quic_connection_free(const void* connection);

/* ---- WebTransport client (draft-02 over HTTP/3, as Kestrel implements it) ----------------------------------------
 * A session is an extended CONNECT (:protocol webtransport, sec-webtransport-http3-draft02: 1) on a QUIC connection of
 * its own. Streams are pqc_stream handles: bidirectional ones read and write, unidirectional ones only write.
 */

/* Completion: status = HTTP status, aux = session ID, handle = session, data = response header blob. A refusal (non-2xx)
 * fails with PQC_E_PROTOCOL and aux = the status code. `headers` is an optional header blob. */
void    pqc_webtransport_connect(const void* client, const uint8_t* uri, size_t uri_length, const uint8_t* headers,
                                 size_t headers_length, pqc_completion callback, void* context);
/* Completion: handle = stream, aux = stream ID. */
void    pqc_webtransport_open_stream(const void* session, int32_t bidirectional, pqc_completion callback, void* context);
/* A bidirectional stream opened by the server. Fails with PQC_E_CLOSED once the session has ended. */
void    pqc_webtransport_accept_stream(const void* session, pqc_completion callback, void* context);
/* Copies the payload before returning; completes once sent (waits for congestion-control room). */
void    pqc_webtransport_send_datagram(const void* session, const uint8_t* data, size_t length, pqc_completion callback,
                                       void* context);
/* Completion: data = payload. Fails with PQC_E_CLOSED once the session has ended. */
void    pqc_webtransport_receive_datagram(const void* session, pqc_completion callback, void* context);
/* The largest datagram payload the path allows now; 0 if the server takes no datagrams. */
size_t  pqc_webtransport_max_datagram_size(const void* session);
/* Completes when the session ends: PQC_OK for a clean end (either side), otherwise the error. */
void    pqc_webtransport_closed(const void* session, pqc_completion callback, void* context);
/* Finishes the CONNECT stream and closes the connection with `code` (0 = H3_NO_ERROR). */
void    pqc_webtransport_close(const void* session, uint32_t code, pqc_completion callback, void* context);
/* Ends the session (pending accepts/receives fail with PQC_E_CLOSED), closes its connection, releases the handle. */
void    pqc_webtransport_free(const void* session);

#ifdef __cplusplus
}
#endif
#endif
