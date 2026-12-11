//! Server transports for Kestrel: TLS over TCP (one duplex stream per connection, HTTP/1.1 and HTTP/2 are parsed by
//! Kestrel) and QUIC (connections of streams, HTTP/3 is parsed by Kestrel).
//!
//! Handshakes run concurrently in the background; accept calls hand out connections that completed one.

use std::ffi::c_void;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::sync::{Mutex, mpsc};
use tokio_util::sync::CancellationToken;

use super::stream::{Sink, Source, Stream};
use super::*;
use crate::tls::{self, SessionInfo};

const BACKLOG: usize = 128;

struct Accepted<T> {
    value: T,
    info: Vec<u8>,
}

fn info_blob(info: &SessionInfo, local: SocketAddr, remote: SocketAddr) -> Vec<u8> {
    let mut blob = BlobWriter::default();
    blob.pair(b"local", local.to_string().as_bytes());
    blob.pair(b"remote", remote.to_string().as_bytes());
    blob.pair(b"protocol", b"TLSv1.3");
    if let Some(alpn) = &info.alpn {
        blob.pair(b"alpn", alpn);
    }
    if let Some(sni) = &info.server_name {
        blob.pair(b"sni", sni.as_bytes());
    }
    if let Some(suite) = &info.cipher_suite {
        blob.pair(b"cipher_suite", suite.as_bytes());
    }
    if let Some(group) = &info.key_exchange_group {
        blob.pair(b"key_exchange_group", group.as_bytes());
    }
    for cert in &info.peer_certificates {
        blob.pair(b"peer_certificate", cert);
    }
    blob.0
}

/// The queue of handshaken connections shared by both listener kinds.
struct AcceptQueue<T> {
    receiver: Mutex<mpsc::Receiver<Accepted<T>>>,
    cancel: CancellationToken,
    local: SocketAddr,
}

impl<T: Send + 'static> AcceptQueue<T> {
    async fn accept(&self) -> Result<Accepted<T>, Error> {
        let mut rx = tokio::select! {
            rx = self.receiver.lock() => rx,
            _ = self.cancel.cancelled() => return Err(Error::new(PQC_E_CLOSED, "the listener is closed")),
        };
        tokio::select! {
            a = rx.recv() => a.ok_or_else(|| Error::new(PQC_E_CLOSED, "the listener is closed")),
            _ = self.cancel.cancelled() => Err(Error::new(PQC_E_CLOSED, "the listener is closed")),
        }
    }
}

fn parse_address(address: *const u8, length: usize) -> Result<SocketAddr, Error> {
    unsafe { str_arg(address, length) }?.parse().map_err(|_| Error::argument("address must be ip:port"))
}

fn write_address(address: SocketAddr, buffer: *mut u8, length: usize) -> usize {
    let text = address.to_string();
    if !buffer.is_null() {
        let n = text.len().min(length);
        // SAFETY: the caller supplies `length` writable bytes.
        unsafe { std::ptr::copy_nonoverlapping(text.as_ptr(), buffer, n) };
    }
    text.len()
}

// ------------------------------------------------------------------------------------------------- TLS over TCP

pub struct TcpListenerHandle {
    queue: AcceptQueue<Arc<Stream>>,
}

/// Binds `address` ("ip:port"; port 0 picks one) and starts accepting TLS connections.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqc_tcp_listen(
    options: *const PqcTlsOptions,
    address: *const u8,
    address_length: usize,
    listener: *mut *const c_void,
) -> i32 {
    guard(|| {
        let parsed = unsafe { parse_options(options) }?;
        let address = parse_address(address, address_length)?;
        let config = tls::server_config(&parsed.settings).map_err(|e| Error::new(PQC_E_TLS, e))?;
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let _rt = runtime().enter();
        let std_listener = std::net::TcpListener::bind(address).map_err(Error::from_io)?;
        std_listener.set_nonblocking(true).map_err(Error::from_io)?;
        let tcp = TcpListener::from_std(std_listener).map_err(Error::from_io)?;
        let local = tcp.local_addr().map_err(Error::from_io)?;
        let (tx, rx) = mpsc::channel(BACKLOG);
        let cancel = CancellationToken::new();
        let timeout = parsed.timeout;
        let loop_cancel = cancel.clone();
        runtime().spawn(async move {
            loop {
                let (socket, remote) = tokio::select! {
                    r = tcp.accept() => match r {
                        Ok(r) => r,
                        Err(_) => { tokio::time::sleep(Duration::from_millis(10)).await; continue; }
                    },
                    _ = loop_cancel.cancelled() => return,
                };
                let _ = socket.set_nodelay(true);
                let acceptor = acceptor.clone();
                let tx = tx.clone();
                let cancel = loop_cancel.clone();
                tokio::spawn(async move {
                    let handshake = tokio::time::timeout(timeout, acceptor.accept(socket));
                    let tls = tokio::select! {
                        r = handshake => match r { Ok(Ok(tls)) => tls, _ => return },
                        _ = cancel.cancelled() => return,
                    };
                    let (_, connection) = tls.get_ref();
                    let sni = connection.server_name().map(str::to_owned);
                    let info = info_blob(&SessionInfo::from_connection(connection, sni.as_deref()), local, remote);
                    let (read, write) = tokio::io::split(tls);
                    let stream = Stream::new(Some(Source::Io(Box::new(read))), Some(Sink::Io(Box::new(write))), 0);
                    let _ = tx.send(Accepted { value: stream, info }).await;
                });
            }
        });
        let handle = Arc::new(TcpListenerHandle { queue: AcceptQueue { receiver: Mutex::new(rx), cancel, local } });
        unsafe { *listener = into_handle(handle) };
        Ok(())
    })
}

/// Completion: status 0, handle = the connection's stream (free with pqc_stream_free), data = connection info blob
/// (pairs: local, remote, protocol, alpn, sni, cipher_suite, key_exchange_group, peer_certificate...).
/// PQC_E_CLOSED once the listener is closed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqc_tcp_accept(listener: *const c_void, callback: CompletionFn, context: *mut c_void) {
    let completion = Completion::new(callback, context);
    let listener = match unsafe { handle_ref::<TcpListenerHandle>(listener) } {
        Ok(l) => l,
        Err(e) => return completion.fail(&e),
    };
    runtime().spawn(async move {
        match listener.queue.accept().await {
            Ok(a) => completion.complete(0, 0, into_handle(a.value), &a.info),
            Err(e) => completion.fail(&e),
        }
    });
}

/// Writes the bound address ("ip:port") into `buffer`; returns its full length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqc_tcp_listener_address(listener: *const c_void, buffer: *mut u8, length: usize) -> usize {
    match unsafe { handle_ref::<TcpListenerHandle>(listener) } {
        Ok(l) => write_address(l.queue.local, buffer, length),
        Err(_) => 0,
    }
}

/// Stops accepting: the socket is closed and pending accepts complete with PQC_E_CLOSED. Connections stay open.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqc_tcp_listener_close(listener: *const c_void) {
    if let Ok(l) = unsafe { handle_ref::<TcpListenerHandle>(listener) } {
        l.queue.cancel.cancel();
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqc_tcp_listener_free(listener: *const c_void) {
    if let Ok(l) = unsafe { handle_ref::<TcpListenerHandle>(listener) } {
        l.queue.cancel.cancel();
    }
    unsafe { free_handle::<TcpListenerHandle>(listener) }
}

// ------------------------------------------------------------------------------------------------- QUIC

pub struct QuicListenerHandle {
    endpoint: quinn::Endpoint,
    queue: AcceptQueue<quinn::Connection>,
}

pub struct QuicConnection {
    connection: quinn::Connection,
}

/// Binds a QUIC endpoint on `address` ("ip:port") and starts accepting connections. ALPN defaults to h3.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqc_quic_listen(
    options: *const PqcTlsOptions,
    address: *const u8,
    address_length: usize,
    listener: *mut *const c_void,
) -> i32 {
    guard(|| {
        let mut parsed = unsafe { parse_options(options) }?;
        let address = parse_address(address, address_length)?;
        if parsed.settings.alpn.is_empty() {
            parsed.settings.alpn = vec![b"h3".to_vec()];
        }
        let key_exchange = parsed.settings.key_exchange;
        let mut config = tls::quic_server_config(&parsed.settings).map_err(|e| Error::new(PQC_E_TLS, e))?;
        let mut transport = quinn::TransportConfig::default();
        transport.max_idle_timeout(Some(Duration::from_secs(120).try_into().unwrap()));
        transport.keep_alive_interval(Some(Duration::from_secs(15)));
        config.transport_config(Arc::new(transport));
        let _rt = runtime().enter();
        let endpoint = quic_endpoint(address, Some(config)).map_err(Error::from_io)?;
        let local = endpoint.local_addr().map_err(Error::from_io)?;
        let (tx, rx) = mpsc::channel(BACKLOG);
        let cancel = CancellationToken::new();
        let timeout = parsed.timeout;
        let loop_cancel = cancel.clone();
        let loop_endpoint = endpoint.clone();
        runtime().spawn(async move {
            loop {
                let incoming = tokio::select! {
                    i = loop_endpoint.accept() => match i { Some(i) => i, None => return },
                    _ = loop_cancel.cancelled() => return,
                };
                let tx = tx.clone();
                let cancel = loop_cancel.clone();
                tokio::spawn(async move {
                    let remote = incoming.remote_address();
                    let connecting = match incoming.accept() {
                        Ok(c) => c,
                        Err(_) => return,
                    };
                    let connection = tokio::select! {
                        r = tokio::time::timeout(timeout, connecting) => match r { Ok(Ok(c)) => c, _ => return },
                        _ = cancel.cancelled() => return,
                    };
                    let info = info_blob(&SessionInfo::from_quic(&connection, key_exchange), local, remote);
                    if let Err(mpsc::error::SendError(a)) = tx.send(Accepted { value: connection, info }).await {
                        a.value.close(0u32.into(), b"server closing");
                    }
                });
            }
        });
        let handle =
            Arc::new(QuicListenerHandle { endpoint, queue: AcceptQueue { receiver: Mutex::new(rx), cancel, local } });
        unsafe { *listener = into_handle(handle) };
        Ok(())
    })
}

/// Completion: status 0, handle = connection (free with pqc_quic_connection_free), data = connection info blob.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqc_quic_accept(listener: *const c_void, callback: CompletionFn, context: *mut c_void) {
    let completion = Completion::new(callback, context);
    let listener = match unsafe { handle_ref::<QuicListenerHandle>(listener) } {
        Ok(l) => l,
        Err(e) => return completion.fail(&e),
    };
    runtime().spawn(async move {
        match listener.queue.accept().await {
            Ok(a) => completion.complete(0, 0, into_handle(Arc::new(QuicConnection { connection: a.value })), &a.info),
            Err(e) => completion.fail(&e),
        }
    });
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqc_quic_listener_address(listener: *const c_void, buffer: *mut u8, length: usize) -> usize {
    match unsafe { handle_ref::<QuicListenerHandle>(listener) } {
        Ok(l) => write_address(l.queue.local, buffer, length),
        Err(_) => 0,
    }
}

/// Stops accepting new connections; established connections continue.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqc_quic_listener_close(listener: *const c_void) {
    if let Ok(l) = unsafe { handle_ref::<QuicListenerHandle>(listener) } {
        l.queue.cancel.cancel();
        l.endpoint.set_server_config(None);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqc_quic_listener_free(listener: *const c_void) {
    if let Ok(l) = unsafe { handle_ref::<QuicListenerHandle>(listener) } {
        l.queue.cancel.cancel();
        l.endpoint.set_server_config(None);
    }
    unsafe { free_handle::<QuicListenerHandle>(listener) }
}

fn quic_stream(send: Option<quinn::SendStream>, recv: Option<quinn::RecvStream>) -> Arc<Stream> {
    let id = send.as_ref().map(|s| s.id()).or_else(|| recv.as_ref().map(|r| r.id())).map(u64::from).unwrap_or(0);
    Stream::new(recv.map(Source::Quic), send.map(Sink::Quic), id)
}

/// Accepts a stream opened by the peer. Completion: status 0 bidirectional or 1 unidirectional (read-only),
/// aux = stream ID, handle = stream. When the connection ends: PQC_E_CLOSED with aux = the application error code.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqc_quic_connection_accept_stream(
    connection: *const c_void,
    callback: CompletionFn,
    context: *mut c_void,
) {
    let completion = Completion::new(callback, context);
    let connection = match unsafe { handle_ref::<QuicConnection>(connection) } {
        Ok(c) => c,
        Err(e) => return completion.fail(&e),
    };
    runtime().spawn(async move {
        let result = tokio::select! {
            r = connection.connection.accept_bi() => r.map(|(s, r)| (0, quic_stream(Some(s), Some(r)))),
            r = connection.connection.accept_uni() => r.map(|r| (1, quic_stream(None, Some(r)))),
        };
        match result {
            Ok((kind, stream)) => {
                let id = stream.id;
                completion.complete(kind, id, into_handle(stream), &[])
            }
            Err(e) => completion.fail(&Error::from_quinn_connection(&e)),
        }
    });
}

/// Opens a stream: bidirectional when `bidirectional` is non-zero, else unidirectional (write-only).
/// Completion: status 0, aux = stream ID, handle = stream.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqc_quic_connection_open_stream(
    connection: *const c_void,
    bidirectional: u32,
    callback: CompletionFn,
    context: *mut c_void,
) {
    let completion = Completion::new(callback, context);
    let connection = match unsafe { handle_ref::<QuicConnection>(connection) } {
        Ok(c) => c,
        Err(e) => return completion.fail(&e),
    };
    runtime().spawn(async move {
        let result = if bidirectional != 0 {
            connection.connection.open_bi().await.map(|(s, r)| quic_stream(Some(s), Some(r)))
        } else {
            connection.connection.open_uni().await.map(|s| quic_stream(Some(s), None))
        };
        match result {
            Ok(stream) => {
                let id = stream.id;
                completion.complete(0, id, into_handle(stream), &[])
            }
            Err(e) => completion.fail(&Error::from_quinn_connection(&e)),
        }
    });
}

/// Closes the connection with an application error code. Pending operations complete with PQC_E_CLOSED.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqc_quic_connection_close(connection: *const c_void, code: u64) {
    if let Ok(c) = unsafe { handle_ref::<QuicConnection>(connection) } {
        c.connection.close(quinn::VarInt::from_u64(code).unwrap_or(quinn::VarInt::MAX), b"");
    }
}

/// Completes when the connection has ended, with PQC_E_CLOSED (aux = the peer's application error code, if it closed
/// the connection), PQC_E_TIMEOUT, or another error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqc_quic_connection_closed(connection: *const c_void, callback: CompletionFn, context: *mut c_void) {
    let completion = Completion::new(callback, context);
    let connection = match unsafe { handle_ref::<QuicConnection>(connection) } {
        Ok(c) => c,
        Err(e) => return completion.fail(&e),
    };
    runtime().spawn(async move {
        let reason = connection.connection.closed().await;
        completion.fail(&Error::from_quinn_connection(&reason));
    });
}

/// Frees the handle; a connection still open is closed with code 0 (pending operations complete with PQC_E_CLOSED).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqc_quic_connection_free(connection: *const c_void) {
    if let Ok(c) = unsafe { handle_ref::<QuicConnection>(connection) } {
        c.connection.close(0u32.into(), b"");
    }
    unsafe { free_handle::<QuicConnection>(connection) }
}
