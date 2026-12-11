//! HTTP client: HTTP/1.1 and HTTP/2 over TLS/TCP (hyper), HTTP/3 over QUIC (quinn + h3).

use std::collections::HashMap;
use std::ffi::c_void;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Uri, Version};
use http_body::Frame;
use hyper_util::client::legacy::Client as HyperClient;
use hyper_util::client::legacy::connect::{Connected, Connection};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{OnceCell, mpsc};

use super::stream::{H3Body, HyperBody, Sink, Source, Stream};
use super::*;
use crate::tls::{self, SessionInfo, TlsSettings};

/// RFC 8305 "Connection Attempt Delay": how long one address gets before the next is tried too.
const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(250);

const ALPN_H1: &[u8] = b"http/1.1";
const ALPN_H2: &[u8] = b"h2";
const ALPN_H3: &[u8] = b"h3";

type BodyFrame = Result<Frame<Bytes>, std::io::Error>;

// ------------------------------------------------------------------------------------------------- request body

/// A request body fed by [`Sink::Channel`]; `None` is an empty body.
pub struct ChannelBody(Option<mpsc::Receiver<BodyFrame>>);

impl http_body::Body for ChannelBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        match &mut self.0 {
            None => Poll::Ready(None),
            Some(rx) => rx.poll_recv(cx),
        }
    }

    fn is_end_stream(&self) -> bool {
        self.0.is_none()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        if self.0.is_none() { http_body::SizeHint::with_exact(0) } else { http_body::SizeHint::default() }
    }
}

// ------------------------------------------------------------------------------------------------- TLS connector

/// One client connection's facts, reported with every response it carries (for curl-style -v output).
#[derive(Clone, Debug)]
pub struct ClientSession {
    /// Numbers this client's connections from 0, in the order they were made (curl's "Connection #n").
    pub id: u64,
    pub remote: Option<SocketAddr>,
    pub info: SessionInfo,
}

impl ClientSession {
    fn next_id() -> u64 {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        NEXT.fetch_add(1, Ordering::Relaxed)
    }

    /// Appends the facts to a response-header blob as ":tls.*" pairs: a header map never holds pseudo-header names,
    /// so readers that only want headers can tell them apart.
    fn write(&self, blob: &mut BlobWriter) {
        blob.pair(b":tls.id", self.id.to_string().as_bytes());
        if let Some(remote) = self.remote {
            blob.pair(b":tls.remote", remote.to_string().as_bytes());
        }
        if let Some(protocol) = &self.info.protocol {
            blob.pair(b":tls.protocol", protocol.as_bytes());
        }
        if let Some(alpn) = &self.info.alpn {
            blob.pair(b":tls.alpn", alpn);
        }
        if let Some(suite) = &self.info.cipher_suite {
            blob.pair(b":tls.cipher_suite", suite.as_bytes());
        }
        if let Some(group) = &self.info.key_exchange_group {
            blob.pair(b":tls.key_exchange_group", group.as_bytes());
        }
        for cert in &self.info.peer_certificates {
            blob.pair(b":tls.peer_certificate", cert);
        }
    }
}

/// A TLS connection as hyper sees it, reporting whether ALPN chose h2, and its session facts as connection extras
/// (which hyper-util copies into the extensions of every response on the connection).
pub struct TlsConnection(tokio_rustls::client::TlsStream<TcpStream>, ClientSession);

impl Connection for TlsConnection {
    fn connected(&self) -> Connected {
        let connected = Connected::new().extra(self.1.clone());
        if self.0.get_ref().1.alpn_protocol() == Some(ALPN_H2) { connected.negotiated_h2() } else { connected }
    }
}

impl AsyncRead for TlsConnection {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for TlsConnection {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

#[derive(Clone)]
pub struct TlsConnector {
    connector: tokio_rustls::TlsConnector,
    timeout: Duration,
}

/// The authority's host, without IPv6 brackets.
pub(crate) fn host_of(uri: &Uri) -> Result<&str, Error> {
    let host = uri.host().ok_or_else(|| Error::argument("the URI has no host"))?;
    Ok(host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host))
}

pub(crate) fn https_port(uri: &Uri) -> Result<u16, Error> {
    match uri.scheme_str() {
        Some("https") => Ok(uri.port_u16().unwrap_or(443)),
        _ => Err(Error::argument("only https URIs are supported")),
    }
}

async fn connect_tls(this: TlsConnector, uri: Uri) -> Result<TokioIo<TlsConnection>, Error> {
    let host = host_of(&uri)?.to_owned();
    let port = https_port(&uri)?;
    let name = ServerName::try_from(host.clone()).map_err(|_| Error::argument(format!("invalid server name {host}")))?;
    let attempt = async {
        let tcp = TcpStream::connect((host.as_str(), port))
            .await
            .map_err(|e| Error::new(PQC_E_CONNECT, format!("cannot connect to {host}:{port}: {e}")))?;
        let _ = tcp.set_nodelay(true);
        let remote = tcp.peer_addr().ok();
        let tls = this.connector.connect(name, tcp).await.map_err(Error::from_io)?;
        let session = ClientSession {
            id: ClientSession::next_id(),
            remote,
            info: SessionInfo::from_connection(tls.get_ref().1, None),
        };
        Ok::<_, Error>((tls, session))
    };
    match tokio::time::timeout(this.timeout, attempt).await {
        Ok(Ok((tls, session))) => Ok(TokioIo::new(TlsConnection(tls, session))),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(Error::new(PQC_E_TIMEOUT, format!("connecting to {host}:{port} timed out"))),
    }
}

/// Carries our classified error through hyper's boxed error chain.
#[derive(Debug)]
pub struct ConnectError(Error);

impl std::fmt::Display for ConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0.message)
    }
}

impl std::error::Error for ConnectError {}

impl tower_service::Service<Uri> for TlsConnector {
    type Response = TokioIo<TlsConnection>;
    type Error = ConnectError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, ConnectError>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), ConnectError>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        Box::pin(connect_tls(self.clone(), uri).map_err_into())
    }
}

trait MapErrInto<T> {
    fn map_err_into(self) -> impl Future<Output = Result<T, ConnectError>> + Send;
}

impl<T, F: Future<Output = Result<T, Error>> + Send> MapErrInto<T> for F {
    fn map_err_into(self) -> impl Future<Output = Result<T, ConnectError>> + Send {
        async move { self.await.map_err(ConnectError) }
    }
}

fn classify_hyper(error: &hyper_util::client::legacy::Error) -> Error {
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(e) = current {
        if let Some(ConnectError(inner)) = e.downcast_ref::<ConnectError>() {
            return inner.clone();
        }
        current = e.source();
    }
    if error.is_connect() {
        return Error::classify(error, PQC_E_CONNECT);
    }
    Error::classify(error, PQC_E_PROTOCOL)
}

// ------------------------------------------------------------------------------------------------- client

type Pool = HyperClient<TlsConnector, ChannelBody>;

/// Every HTTP/3 connection advertises WebTransport (draft-02), extended CONNECT and HTTP datagrams: Kestrel with
/// WebTransport enabled refuses clients whose settings differ from its own.
pub(crate) fn h3_builder() -> h3::client::Builder {
    let mut builder = h3::client::builder();
    builder
        .enable_extended_connect(true)
        .enable_datagram(true)
        .enable_webtransport(true)
        .max_webtransport_sessions(1);
    builder
}

struct H3Connection {
    send: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    connection: quinn::Connection,
    session: ClientSession,
}

pub struct Client {
    settings: TlsSettings,
    timeout: Duration,
    /// ALPN http/1.1 only.
    h1: Pool,
    /// ALPN h2 only; HTTP/2 required.
    h2: Pool,
    /// ALPN h2, http/1.1.
    h2_or_h1: Pool,
    quic: OnceCell<(quinn::Endpoint, Option<quinn::Endpoint>)>,
    h3: tokio::sync::Mutex<HashMap<String, Arc<H3Connection>>>,
}

impl Client {
    pub fn new(mut settings: TlsSettings, timeout: Duration) -> Result<Arc<Self>, Error> {
        settings.client_auth = None;
        let pool = |alpn: &[&[u8]], h2_only: bool| -> Result<Pool, Error> {
            let mut s = settings.clone();
            s.alpn = alpn.iter().map(|p| p.to_vec()).collect();
            let config = tls::client_config(&s).map_err(|e| Error::new(PQC_E_TLS, e))?;
            let connector = TlsConnector { connector: tokio_rustls::TlsConnector::from(Arc::new(config)), timeout };
            let mut builder = HyperClient::builder(TokioExecutor::new());
            builder.http2_only(h2_only).pool_idle_timeout(Duration::from_secs(90));
            Ok(builder.build(connector))
        };
        Ok(Arc::new(Self {
            h1: pool(&[ALPN_H1], false)?,
            h2: pool(&[ALPN_H2], true)?,
            h2_or_h1: pool(&[ALPN_H2, ALPN_H1], false)?,
            settings,
            timeout,
            quic: OnceCell::new(),
            h3: tokio::sync::Mutex::new(HashMap::new()),
        }))
    }

    async fn quic_endpoint(&self, v6: bool) -> Result<quinn::Endpoint, Error> {
        let (v4, v6_endpoint) = self
            .quic
            .get_or_try_init(|| async {
                let mut s = self.settings.clone();
                s.alpn = vec![ALPN_H3.to_vec()];
                let config = tls::quic_client_config(&s).map_err(|e| Error::new(PQC_E_TLS, e))?;
                let mut v4 = quic_endpoint("0.0.0.0:0".parse().unwrap(), None).map_err(Error::from_io)?;
                v4.set_default_client_config(config.clone());
                let v6 = quic_endpoint("[::]:0".parse().unwrap(), None).ok().map(|mut e| {
                    e.set_default_client_config(config);
                    e
                });
                Ok::<_, Error>((v4, v6))
            })
            .await?;
        if v6 {
            v6_endpoint.clone().ok_or_else(|| Error::new(PQC_E_CONNECT, "IPv6 is not available"))
        } else {
            Ok(v4.clone())
        }
    }

    pub(crate) fn timeout(&self) -> Duration {
        self.timeout
    }

    /// A new QUIC connection (ALPN h3) to host:port, trying every resolved address, within the connect timeout.
    pub(crate) async fn quic_connect(&self, host: &str, port: u16) -> Result<quinn::Connection, Error> {
        let connect = async {
            let addresses: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
                .await
                .map_err(|e| Error::new(PQC_E_CONNECT, format!("cannot resolve {host}: {e}")))?
                .collect();
            // Happy eyeballs (RFC 8305): try the addresses in turn, starting the next one 250 ms after the previous
            // unless a connection is up by then. QUIC ignores ICMP errors, so trying one address at a time would let
            // a dead address eat the whole timeout; starting all at once makes the server do a full handshake (key
            // exchange and signature) per address, for every connection.
            let mut attempts = tokio::task::JoinSet::new();
            let mut last = Error::new(PQC_E_CONNECT, format!("{host} has no addresses"));
            let mut delay = Duration::ZERO;
            for address in addresses {
                let endpoint = match self.quic_endpoint(address.is_ipv6()).await {
                    Ok(e) => e,
                    Err(e) => {
                        last = e;
                        continue;
                    }
                };
                let host = host.to_owned();
                attempts.spawn(async move {
                    tokio::time::sleep(delay).await;
                    let connecting = endpoint.connect(address, &host).map_err(|e| Error::argument(e.to_string()))?;
                    connecting.await.map_err(|e| Error::from_quinn_connection(&e))
                });
                delay += HAPPY_EYEBALLS_DELAY;
            }
            while let Some(result) = attempts.join_next().await {
                match result {
                    Ok(Ok(c)) => return Ok(c), // dropping the set aborts the other attempts
                    Ok(Err(e)) => last = e,
                    Err(_) => {}
                }
            }
            Err(last)
        };
        tokio::time::timeout(self.timeout, connect)
            .await
            .map_err(|_| Error::new(PQC_E_TIMEOUT, format!("QUIC connection to {host}:{port} timed out")))?
    }

    async fn h3_connection(&self, uri: &Uri) -> Result<Arc<H3Connection>, Error> {
        let host = host_of(uri)?.to_owned();
        let port = https_port(uri)?;
        let key = format!("{host}:{port}");
        let mut pool = self.h3.lock().await;
        if let Some(c) = pool.get(&key) {
            if c.connection.close_reason().is_none() {
                return Ok(c.clone());
            }
            pool.remove(&key);
        }
        let connection = self.quic_connect(&host, port).await?;
        let (mut driver, send) = h3_builder()
            .build(h3_quinn::Connection::new(connection.clone()))
            .await
            .map_err(|e| Error::classify(&e, PQC_E_PROTOCOL))?;
        tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });
        let session = ClientSession {
            id: ClientSession::next_id(),
            remote: Some(connection.remote_address()),
            info: SessionInfo::from_quic_client(&connection, self.settings.key_exchange),
        };
        let entry = Arc::new(H3Connection { send, connection, session });
        pool.insert(key, entry.clone());
        Ok(entry)
    }

    async fn send_h3(
        &self,
        request: Request<()>,
        body: Option<mpsc::Receiver<BodyFrame>>,
        stream: &Arc<Stream>,
    ) -> Result<(http::response::Parts, u64, Option<ClientSession>), Error> {
        let connection = self.h3_connection(request.uri()).await?;
        let mut send = connection.send.clone();
        let request_stream = send.send_request(request).await.map_err(|e| Error::classify(&e, PQC_E_PROTOCOL))?;
        let (mut tx, mut rx) = request_stream.split();
        // Request body pump.
        tokio::spawn(async move {
            if let Some(mut body) = body {
                while let Some(frame) = body.recv().await {
                    let result = match frame {
                        Ok(frame) => match frame.into_data() {
                            Ok(data) => tx.send_data(data).await,
                            Err(frame) => match frame.into_trailers() {
                                Ok(t) => tx.send_trailers(t).await,
                                Err(_) => Ok(()),
                            },
                        },
                        Err(_) => {
                            tx.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
                            return;
                        }
                    };
                    if result.is_err() {
                        return;
                    }
                }
            }
            let _ = tx.finish().await;
        });
        let response = rx.recv_response().await.map_err(|e| Error::classify(&e, PQC_E_PROTOCOL))?;
        let (parts, ()) = response.into_parts();
        stream.set_source(Source::H3(H3Body::new(rx, stream.trailers_sender()))).await;
        Ok((parts, 30, Some(connection.session.clone())))
    }

    async fn send_tcp(
        &self,
        pool: &Pool,
        mut request: Request<()>,
        body: Option<mpsc::Receiver<BodyFrame>>,
        require_h2: bool,
        stream: &Arc<Stream>,
    ) -> Result<(http::response::Parts, u64, Option<ClientSession>), Error> {
        *request.version_mut() = if require_h2 { Version::HTTP_2 } else { Version::HTTP_11 };
        let (parts, ()) = request.into_parts();
        let response = pool.request(Request::from_parts(parts, ChannelBody(body))).await.map_err(|e| classify_hyper(&e))?;
        let version = match response.version() {
            Version::HTTP_2 => 20,
            Version::HTTP_10 => 10,
            _ => 11,
        };
        let session = response.extensions().get::<ClientSession>().cloned();
        let (parts, incoming) = response.into_parts();
        stream.set_source(Source::Hyper(HyperBody::new(incoming, stream.trailers_sender()))).await;
        Ok((parts, version, session))
    }

    async fn send(
        self: Arc<Self>,
        request: Request<()>,
        body: Option<mpsc::Receiver<BodyFrame>>,
        version: u32,
        policy: u32,
        stream: &Arc<Stream>,
    ) -> Result<(http::response::Parts, u64, Option<ClientSession>), Error> {
        const EXACT: u32 = 0;
        const OR_LOWER: u32 = 1;
        match (version, policy) {
            (30, EXACT) => self.send_h3(request, body, stream).await,
            (30, OR_LOWER) => {
                // Fall back only when no QUIC connection could be made, before anything was sent.
                match self.h3_connection(request.uri()).await {
                    Ok(_) => self.send_h3(request, body, stream).await,
                    Err(e) if matches!(e.status, PQC_E_CONNECT | PQC_E_TIMEOUT | PQC_E_IO) => {
                        self.send_tcp(&self.h2_or_h1, request, body, false, stream).await
                    }
                    Err(e) => Err(e),
                }
            }
            (20, EXACT) | (20, 2) => self.send_tcp(&self.h2, request, body, true, stream).await,
            (20, OR_LOWER) | (11, 2) => self.send_tcp(&self.h2_or_h1, request, body, false, stream).await,
            (11, EXACT) | (11, OR_LOWER) => self.send_tcp(&self.h1, request, body, false, stream).await,
            _ => Err(Error::argument("version must be 11, 20 or 30 and policy 0 (exact), 1 (or lower) or 2 (or higher)")),
        }
    }
}

// ------------------------------------------------------------------------------------------------- C ABI

#[repr(C)]
pub struct PqcRequest {
    pub method: *const u8,
    pub method_length: usize,
    /// Absolute https URI.
    pub uri: *const u8,
    pub uri_length: usize,
    /// Header blob.
    pub headers: *const u8,
    pub headers_length: usize,
    /// 11, 20 or 30.
    pub version: u32,
    /// 0 exact, 1 or lower, 2 or higher.
    pub version_policy: u32,
    /// 0: no body. 1: the body is written to the returned stream and ended with pqc_stream_finish.
    pub has_body: u32,
}

/// Creates a client. Options: trust anchors (required), and a certificate chain and key for mutual TLS.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqc_client_new(options: *const PqcTlsOptions, client: *mut *const c_void) -> i32 {
    guard(|| {
        let parsed = unsafe { parse_options(options) }?;
        let _rt = runtime().enter();
        let c = Client::new(parsed.settings, parsed.timeout)?;
        unsafe { *client = into_handle(c) };
        Ok(())
    })
}

/// Sends a request. Returns the exchange's stream at once (write the request body to it; after the completion, read
/// the response body from it), or null on an invalid request, with the callback invoked with the error.
/// Completion: status = HTTP status code, aux = HTTP version (10, 11, 20, 30), data = response header blob, followed by
/// the connection's facts as ":tls.*" pairs (id, remote, protocol, alpn, cipher_suite, key_exchange_group, and one
/// peer_certificate per DER certificate, end-entity first).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqc_client_send(
    client: *const c_void,
    request: *const PqcRequest,
    callback: CompletionFn,
    context: *mut c_void,
) -> *const c_void {
    let completion = Completion::new(callback, context);
    let prepared = (|| -> Result<_, Error> {
        let client = unsafe { handle_ref::<Client>(client) }?;
        let r = unsafe { request.as_ref() }.ok_or_else(|| Error::argument("request is required"))?;
        let method = http::Method::from_bytes(unsafe { bytes_arg(r.method, r.method_length) })
            .map_err(|_| Error::argument("invalid method"))?;
        let uri: Uri = unsafe { str_arg(r.uri, r.uri_length) }?.parse().map_err(|_| Error::argument("invalid URI"))?;
        https_port(&uri)?;
        host_of(&uri)?;
        let headers = headers_from_blob(unsafe { bytes_arg(r.headers, r.headers_length) })?;
        let mut builder = Request::builder().method(method).uri(uri);
        *builder.headers_mut().unwrap() = headers;
        let request = builder.body(()).map_err(|e| Error::argument(e.to_string()))?;
        Ok((client, request, r.version, r.version_policy, r.has_body != 0))
    })();
    let (client, request, version, policy, has_body) = match prepared {
        Ok(p) => p,
        Err(e) => {
            completion.fail(&e);
            return std::ptr::null();
        }
    };
    let (tx, rx) = mpsc::channel::<BodyFrame>(4);
    let body = if has_body { Some(rx) } else { None };
    let stream = Stream::new_http(Sink::Channel(tx));
    if !has_body {
        // Nothing to write: drop the sender now.
        let s = stream.clone();
        runtime().spawn(async move {
            let _ = s.finish(None).await;
        });
    }
    let handle = into_handle(stream.clone());
    runtime().spawn(async move {
        match client.send(request, body, version, policy, &stream).await {
            Ok((parts, version, session)) => {
                let mut blob = BlobWriter::default();
                blob.headers(&parts.headers);
                if let Some(session) = session {
                    session.write(&mut blob);
                }
                completion.complete(parts.status.as_u16() as i64, version, std::ptr::null_mut(), &blob.0);
            }
            Err(e) => {
                stream.fail_trailers(&e.message);
                completion.fail(&e);
            }
        }
    });
    handle
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqc_client_free(client: *const c_void) {
    unsafe { free_handle::<Client>(client) }
}

