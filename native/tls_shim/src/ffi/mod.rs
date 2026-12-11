//! The C ABI used by PqcTls.Native; include/pqctls.h is its C declaration and contract.
//!
//! Conventions:
//! * Objects are opaque handles (`Arc` pointers). Every handle is released exactly once with its `_free` function;
//!   operations in flight keep their own reference, so freeing never invalidates a pending operation.
//! * Synchronous functions return [`PQC_OK`] or a negative status; the message is then available from
//!   [`pqc_last_error`] on the same thread.
//! * Asynchronous functions take a [`CompletionFn`] and a context pointer, and invoke the callback exactly once, on a
//!   runtime thread, possibly before the call returns. Buffers passed to them must stay valid and pinned until then.
//! * Lists (headers, certificates, ALPN protocols, connection facts) are "blobs": a sequence of fields, each a
//!   little-endian u32 length followed by that many bytes. Headers and facts are pairs of fields (name, value).

pub mod client;
pub mod server;
pub mod stream;
pub mod webtransport;

use std::cell::RefCell;
use std::ffi::c_void;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use tokio::runtime::Runtime;

use crate::tls::{ClientAuth, TlsSettings};

pub const PQC_OK: i64 = 0;
/// I/O or other failure; the message says more.
pub const PQC_E_IO: i64 = -1;
/// The operation was cancelled by a local abort, close or free.
pub const PQC_E_ABORTED: i64 = -2;
/// TLS failure: handshake, certificate validation or policy.
pub const PQC_E_TLS: i64 = -3;
/// Closed: the listener or connection is closed. For a QUIC connection closed by the peer, `aux` is its error code.
pub const PQC_E_CLOSED: i64 = -4;
/// The peer reset the stream (or stopped reading it); `aux` is its application error code.
pub const PQC_E_RESET: i64 = -5;
pub const PQC_E_ARGUMENT: i64 = -6;
pub const PQC_E_TIMEOUT: i64 = -7;
/// HTTP protocol error, or the server does not speak the required HTTP version.
pub const PQC_E_PROTOCOL: i64 = -8;
/// The connection could not be established (resolution, refused, unreachable).
pub const PQC_E_CONNECT: i64 = -9;
/// A bug: an operation was dropped without completing.
pub const PQC_E_INTERNAL: i64 = -10;

#[derive(Clone, Debug)]
pub struct Error {
    pub status: i64,
    pub aux: u64,
    pub message: String,
}

impl Error {
    pub fn new(status: i64, message: impl Into<String>) -> Self {
        Self { status, aux: 0, message: message.into() }
    }

    pub fn with_aux(mut self, aux: u64) -> Self {
        self.aux = aux;
        self
    }

    pub fn aborted() -> Self {
        Self::new(PQC_E_ABORTED, "the operation was aborted")
    }

    pub fn argument(message: impl Into<String>) -> Self {
        Self::new(PQC_E_ARGUMENT, message)
    }

    /// Classifies an error by walking its source chain.
    pub fn classify(error: &(dyn std::error::Error + 'static), default_status: i64) -> Self {
        let message = chain_message(error);
        let mut current: Option<&(dyn std::error::Error + 'static)> = Some(error);
        while let Some(e) = current {
            if e.downcast_ref::<rustls::Error>().is_some() {
                return Self::new(PQC_E_TLS, message);
            }
            if let Some(io) = e.downcast_ref::<std::io::Error>() {
                if let Some(inner) = io.get_ref() {
                    if inner.downcast_ref::<rustls::Error>().is_some() {
                        return Self::new(PQC_E_TLS, message);
                    }
                }
                match io.kind() {
                    std::io::ErrorKind::TimedOut => return Self::new(PQC_E_TIMEOUT, message),
                    std::io::ErrorKind::ConnectionRefused
                    | std::io::ErrorKind::HostUnreachable
                    | std::io::ErrorKind::NetworkUnreachable
                    | std::io::ErrorKind::AddrNotAvailable => return Self::new(PQC_E_CONNECT, message),
                    _ => {}
                }
            }
            if let Some(q) = e.downcast_ref::<quinn::ConnectionError>() {
                return Self::from_quinn_connection(q);
            }
            current = e.source();
        }
        Self::new(default_status, message)
    }

    pub fn from_io(error: std::io::Error) -> Self {
        Self::classify(&error, PQC_E_IO)
    }

    pub fn from_quinn_connection(error: &quinn::ConnectionError) -> Self {
        use quinn::ConnectionError as E;
        match error {
            E::ApplicationClosed(close) => Self::new(PQC_E_CLOSED, format!("closed by peer: {close}"))
                .with_aux(close.error_code.into_inner()),
            E::LocallyClosed => Self::new(PQC_E_CLOSED, "the connection was closed locally"),
            E::TimedOut => Self::new(PQC_E_TIMEOUT, "the QUIC connection timed out"),
            // CRYPTO_ERROR codes (0x100-0x1ff) carry a TLS alert: certificate, name or policy failures.
            E::TransportError(t) if is_crypto_error(t.code) => Self::new(PQC_E_TLS, t.to_string()),
            E::ConnectionClosed(c) if is_crypto_error(c.error_code) => Self::new(PQC_E_TLS, c.to_string()),
            E::ConnectionClosed(c) => Self::new(PQC_E_CLOSED, c.to_string()),
            other => Self::new(PQC_E_IO, other.to_string()),
        }
    }
}

fn is_crypto_error(code: quinn::TransportErrorCode) -> bool {
    (0x100..=0x1ff).contains(&u64::from(code))
}

fn chain_message(error: &(dyn std::error::Error + 'static)) -> String {
    let mut message = error.to_string();
    let mut current = error.source();
    while let Some(e) = current {
        let text = e.to_string();
        if !message.contains(&text) {
            message.push_str(": ");
            message.push_str(&text);
        }
        current = e.source();
    }
    message
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

// ------------------------------------------------------------------------------------------------- completions

/// `void (*)(void* ctx, int64_t status, uint64_t aux, void* handle, const uint8_t* data, size_t len)`
pub type CompletionFn =
    unsafe extern "C" fn(ctx: *mut c_void, status: i64, aux: u64, handle: *mut c_void, data: *const u8, len: usize);

/// Invokes the caller's callback exactly once: explicitly, or with [`PQC_E_INTERNAL`] if dropped (a panic in the
/// task, for example), so a .NET awaiter can never hang.
pub struct Completion {
    callback: CompletionFn,
    context: usize,
    done: bool,
}

impl Completion {
    pub fn new(callback: CompletionFn, context: *mut c_void) -> Self {
        Self { callback, context: context as usize, done: false }
    }

    // `handle` is an opaque value handed to the callback, never dereferenced here.
    #[allow(clippy::not_unsafe_ptr_arg_deref)]
    pub fn complete(mut self, status: i64, aux: u64, handle: *mut c_void, data: &[u8]) {
        self.done = true;
        // SAFETY: the caller supplied a valid callback; data is valid for the duration of the call.
        unsafe { (self.callback)(self.context as *mut c_void, status, aux, handle, data.as_ptr(), data.len()) }
    }

    pub fn ok(self, status: i64) {
        self.complete(status, 0, std::ptr::null_mut(), &[])
    }

    pub fn fail(self, error: &Error) {
        self.complete(error.status, error.aux, std::ptr::null_mut(), error.message.as_bytes())
    }

    pub fn result(self, result: Result<i64, Error>) {
        match result {
            Ok(status) => self.ok(status),
            Err(e) => self.fail(&e),
        }
    }
}

impl Drop for Completion {
    fn drop(&mut self) {
        if !self.done {
            let message = b"internal error: the operation ended without completing";
            // SAFETY: as in `complete`.
            unsafe {
                (self.callback)(
                    self.context as *mut c_void,
                    PQC_E_INTERNAL,
                    0,
                    std::ptr::null_mut(),
                    message.as_ptr(),
                    message.len(),
                )
            }
        }
    }
}

// ------------------------------------------------------------------------------------------------- runtime, errors

/// Kernel socket buffer for QUIC endpoints. Every connection of an endpoint shares its one UDP socket, and the
/// default (often 208-256 KiB) overflows when many handshakes or large transfers arrive at once; QUIC treats the
/// drops as loss, and its doubling retransmit timer can then push a handshake past the timeout. Linux caps the value
/// at net.core.rmem_max / wmem_max.
const QUIC_SOCKET_BUFFER: usize = 4 * 1024 * 1024;

/// A QUIC endpoint on `address` with enlarged socket buffers; a server when `server` is given. Needs the runtime entered.
pub(crate) fn quic_endpoint(address: std::net::SocketAddr, server: Option<quinn::ServerConfig>) -> std::io::Result<quinn::Endpoint> {
    use socket2::{Domain, Protocol, Socket, Type};
    let socket = Socket::new(Domain::for_address(address), Type::DGRAM, Some(Protocol::UDP))?;
    // Best effort: a smaller buffer still works, as before.
    let _ = socket.set_recv_buffer_size(QUIC_SOCKET_BUFFER);
    let _ = socket.set_send_buffer_size(QUIC_SOCKET_BUFFER);
    socket.bind(&address.into())?;
    let runtime = quinn::default_runtime().ok_or_else(|| std::io::Error::other("no async runtime for QUIC"))?;
    quinn::Endpoint::new(quinn::EndpointConfig::default(), server, socket.into(), runtime)
}

pub fn runtime() -> &'static Runtime {
    static RUNTIME: OnceLock<Runtime> = OnceLock::new();
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_name("pqctls")
            .build()
            .expect("cannot start the tokio runtime")
    })
}

thread_local! {
    static LAST_ERROR: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

pub fn set_last_error(error: &Error) -> i32 {
    LAST_ERROR.with(|e| *e.borrow_mut() = error.message.as_bytes().to_vec());
    error.status as i32
}

/// Runs a synchronous entry point: maps errors to a status plus last-error message, and contains panics.
pub fn guard(f: impl FnOnce() -> Result<(), Error>) -> i32 {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(Ok(())) => PQC_OK as i32,
        Ok(Err(e)) => set_last_error(&e),
        Err(_) => set_last_error(&Error::new(PQC_E_INTERNAL, "internal error (panic)")),
    }
}

/// Copies the calling thread's last error message (UTF-8) into `buffer`; returns its full length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqc_last_error(buffer: *mut u8, length: usize) -> usize {
    LAST_ERROR.with(|e| {
        let e = e.borrow();
        if !buffer.is_null() {
            let n = e.len().min(length);
            // SAFETY: the caller supplies `length` writable bytes.
            unsafe { std::ptr::copy_nonoverlapping(e.as_ptr(), buffer, n) };
        }
        e.len()
    })
}

/// Sets the directory holding the signature libraries, libpqcsqisign_* and libpqcqruov_* (UTF-8 path), and starts
/// the runtime. Call once, before anything else; a null/empty path keeps the default search ($PQC_SIGNATURE_DIR or
/// $PQC_SQISIGN_DIR, then the loader's).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqc_init(signature_directory: *const u8, length: usize) -> i32 {
    guard(|| {
        // SAFETY: caller contract.
        let dir = unsafe { str_arg(signature_directory, length) }?;
        if !dir.is_empty() {
            crate::signature::set_library_directory(std::path::Path::new(dir));
        }
        runtime();
        Ok(())
    })
}

// ------------------------------------------------------------------------------------------------- arguments, blobs

/// # Safety
/// `pointer` must be null (with `length` 0) or valid for `length` bytes for the returned lifetime.
pub unsafe fn bytes_arg<'a>(pointer: *const u8, length: usize) -> &'a [u8] {
    if pointer.is_null() || length == 0 { &[] } else { unsafe { std::slice::from_raw_parts(pointer, length) } }
}

/// # Safety
/// As [`bytes_arg`].
pub unsafe fn str_arg<'a>(pointer: *const u8, length: usize) -> Result<&'a str, Error> {
    std::str::from_utf8(unsafe { bytes_arg(pointer, length) }).map_err(|_| Error::argument("string is not UTF-8"))
}

pub fn read_blob(mut data: &[u8]) -> Result<Vec<&[u8]>, Error> {
    let mut fields = Vec::new();
    while !data.is_empty() {
        if data.len() < 4 {
            return Err(Error::argument("malformed blob"));
        }
        let n = u32::from_le_bytes(data[..4].try_into().unwrap()) as usize;
        data = &data[4..];
        if data.len() < n {
            return Err(Error::argument("malformed blob"));
        }
        fields.push(&data[..n]);
        data = &data[n..];
    }
    Ok(fields)
}

#[derive(Default)]
pub struct BlobWriter(pub Vec<u8>);

impl BlobWriter {
    pub fn field(&mut self, bytes: &[u8]) -> &mut Self {
        self.0.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        self.0.extend_from_slice(bytes);
        self
    }

    pub fn pair(&mut self, name: &[u8], value: &[u8]) -> &mut Self {
        self.field(name).field(value)
    }

    pub fn headers(&mut self, headers: &http::HeaderMap) -> &mut Self {
        for (name, value) in headers {
            self.pair(name.as_str().as_bytes(), value.as_bytes());
        }
        self
    }
}

pub fn headers_from_blob(data: &[u8]) -> Result<http::HeaderMap, Error> {
    let fields = read_blob(data)?;
    if fields.len() % 2 != 0 {
        return Err(Error::argument("header blob must hold name/value pairs"));
    }
    let mut map = http::HeaderMap::with_capacity(fields.len() / 2);
    for pair in fields.chunks(2) {
        let name = http::HeaderName::from_bytes(pair[0])
            .map_err(|_| Error::argument(format!("invalid header name {:?}", String::from_utf8_lossy(pair[0]))))?;
        let value = http::HeaderValue::from_bytes(pair[1])
            .map_err(|_| Error::argument(format!("invalid value for header {name}")))?;
        map.append(name, value);
    }
    Ok(map)
}

/// TLS material and policy, as passed by PqcTls.Native.
#[repr(C)]
pub struct PqcTlsOptions {
    /// Blob of DER certificates.
    pub trust_anchors: *const u8,
    pub trust_anchors_length: usize,
    /// Blob of DER certificates, end-entity first.
    pub certificate_chain: *const u8,
    pub certificate_chain_length: usize,
    /// PKCS#8 DER.
    pub private_key: *const u8,
    pub private_key_length: usize,
    /// Blob of ALPN protocol names (servers; clients choose their own from the requested HTTP version).
    pub alpn: *const u8,
    pub alpn_length: usize,
    /// 0 none, 1 optional, 2 required (servers).
    pub client_auth: u32,
    /// Handshake (servers) or connect (clients) timeout; 0 for the default of 10 seconds.
    pub timeout_ms: u32,
    /// Clients: 1 accepts any server certificate (curl --insecure); the handshake signature is still checked.
    pub insecure: u32,
    /// Key-exchange group: 0 HQC-256 (the default), 1 HQC-192, 2 HQC-128, 3 ML-KEM-1024. Both ends must agree.
    pub key_exchange: u32,
}

pub struct ParsedOptions {
    pub settings: TlsSettings,
    pub timeout: Duration,
}

/// # Safety
/// `options` must be null or point to a valid [`PqcTlsOptions`] whose buffers are valid.
pub unsafe fn parse_options(options: *const PqcTlsOptions) -> Result<ParsedOptions, Error> {
    let o = unsafe { options.as_ref() }.ok_or_else(|| Error::argument("options are required"))?;
    let certs = |p, n| -> Result<Vec<rustls::pki_types::CertificateDer<'static>>, Error> {
        Ok(read_blob(unsafe { bytes_arg(p, n) })?.into_iter().map(|c| c.to_vec().into()).collect())
    };
    let key = unsafe { bytes_arg(o.private_key, o.private_key_length) };
    Ok(ParsedOptions {
        settings: TlsSettings {
            trust_anchors: certs(o.trust_anchors, o.trust_anchors_length)?,
            certificate_chain: certs(o.certificate_chain, o.certificate_chain_length)?,
            private_key: (!key.is_empty()).then(|| key.to_vec()),
            alpn: read_blob(unsafe { bytes_arg(o.alpn, o.alpn_length) })?.into_iter().map(<[u8]>::to_vec).collect(),
            client_auth: Some(match o.client_auth {
                0 => ClientAuth::None,
                1 => ClientAuth::Optional,
                2 => ClientAuth::Required,
                _ => return Err(Error::argument("client_auth must be 0, 1 or 2")),
            }),
            insecure: o.insecure != 0,
            key_exchange: *crate::tls::KeyExchange::ALL
                .get(o.key_exchange as usize)
                .ok_or_else(|| Error::argument("key_exchange must be 0, 1, 2, 3 or 4"))?,
        },
        timeout: Duration::from_millis(if o.timeout_ms == 0 { 10_000 } else { o.timeout_ms as u64 }),
    })
}

// ------------------------------------------------------------------------------------------------- handles

pub fn into_handle<T>(value: Arc<T>) -> *mut c_void {
    Arc::into_raw(value) as *mut c_void
}

/// Borrows a handle as a new reference.
///
/// # Safety
/// `handle` must have come from [`into_handle`] for the same `T` and not yet been freed.
pub unsafe fn handle_ref<T>(handle: *const c_void) -> Result<Arc<T>, Error> {
    if handle.is_null() {
        return Err(Error::argument("null handle"));
    }
    unsafe {
        Arc::increment_strong_count(handle as *const T);
        Ok(Arc::from_raw(handle as *const T))
    }
}

/// # Safety
/// As [`handle_ref`]; the handle must not be used again.
pub unsafe fn free_handle<T>(handle: *const c_void) {
    if !handle.is_null() {
        drop(unsafe { Arc::from_raw(handle as *const T) });
    }
}

/// A pointer moved into a task; the caller keeps the memory pinned until the completion runs.
#[derive(Clone, Copy)]
pub struct SendPtr(pub *mut u8);
// SAFETY: the memory is owned by the caller, who guarantees it stays valid until the completion is invoked.
unsafe impl Send for SendPtr {}
