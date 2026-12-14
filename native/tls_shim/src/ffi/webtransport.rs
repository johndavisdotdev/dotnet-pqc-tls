//! WebTransport over HTTP/3 (draft-ietf-webtrans-http3-02, the version Kestrel implements), client side.
//!
//! A session is an extended CONNECT request (`:protocol webtransport`) on its own QUIC connection, so the session
//! owns the connection's incoming bidirectional streams and datagrams. Streams carry a header naming the session:
//! bidirectional streams start with the WEBTRANSPORT_STREAM signal (0x41), unidirectional ones with the stream type
//! 0x54, each followed by the session ID (the CONNECT stream's ID). Datagrams (RFC 9297) start with the quarter
//! stream ID. The session ends when the CONNECT stream ends or the connection closes.

use std::ffi::c_void;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};
use h3::ext::Protocol;
use http::{Method, Request, Uri};
use tokio::sync::{Mutex, watch};

use super::client::{Client, h3_builder, host_of, https_port};
use super::stream::{Sink, Source, Stream};
use super::*;

const WEBTRANSPORT_BIDI_SIGNAL: u64 = 0x41;
const WEBTRANSPORT_UNI_STREAM: u64 = 0x54;
/// H3_NO_ERROR.
const H3_NO_ERROR: u32 = 0x100;
/// The header that negotiates draft-02 with Kestrel (and Chromium's implementation).
const DRAFT02_HEADER: &str = "sec-webtransport-http3-draft02";

/// CONNECT attempts on one connection while the server answers H3_SETTINGS_ERROR (it has not yet seen our SETTINGS).
const SETTINGS_ATTEMPTS: u32 = 8;
/// Connections to try while the server resets the CONNECT before responding.
const CONNECTION_ATTEMPTS: u32 = 3;

type ConnectSend = h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>;

pub struct Session {
    connection: quinn::Connection,
    session_id: u64,
    /// The CONNECT stream's send side: finishing it ends the session.
    connect: Mutex<Option<ConnectSend>>,
    /// None while the session is open; then why it ended (PQC_OK for a clean end).
    closed: watch::Sender<Option<Error>>,
    /// Keeps the HTTP/3 connection's request side (and so the connection) alive.
    _requests: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
}

fn encode_varint(buffer: &mut BytesMut, value: u64) {
    match value {
        0..=0x3f => buffer.extend_from_slice(&[value as u8]),
        0x40..=0x3fff => buffer.extend_from_slice(&(0x4000 | value as u16).to_be_bytes()),
        0x4000..=0x3fff_ffff => buffer.extend_from_slice(&(0x8000_0000 | value as u32).to_be_bytes()),
        _ => buffer.extend_from_slice(&(0xc000_0000_0000_0000 | value).to_be_bytes()),
    }
}

fn decode_varint(data: &mut Bytes) -> Option<u64> {
    let first = *data.first()?;
    let length = 1usize << (first >> 6);
    if data.len() < length {
        return None;
    }
    let mut value = u64::from(first & 0x3f);
    for byte in &data[1..length] {
        value = (value << 8) | u64::from(*byte);
    }
    data.advance(length);
    Some(value)
}

async fn read_varint(stream: &mut quinn::RecvStream) -> Result<u64, Error> {
    let mut first = [0u8; 1];
    stream.read_exact(&mut first).await.map_err(|e| Error::new(PQC_E_PROTOCOL, format!("stream header: {e}")))?;
    let length = 1usize << (first[0] >> 6);
    let mut rest = [0u8; 7];
    stream
        .read_exact(&mut rest[..length - 1])
        .await
        .map_err(|e| Error::new(PQC_E_PROTOCOL, format!("stream header: {e}")))?;
    Ok(rest[..length - 1].iter().fold(u64::from(first[0] & 0x3f), |v, b| (v << 8) | u64::from(*b)))
}

/// Sends the extended CONNECT on `requests`. None when the server reset it before responding, in a way a new
/// connection may fix; each reset's code is added to `resets`.
async fn request_session(
    requests: &mut h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    uri: &Uri,
    headers: &http::HeaderMap,
    resets: &mut Vec<String>,
) -> Result<Option<(h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>, http::Response<()>)>, Error> {
    for attempt in 1..=SETTINGS_ATTEMPTS {
        let mut builder = Request::builder().method(Method::CONNECT).uri(uri.clone());
        *builder.headers_mut().unwrap() = headers.clone();
        let mut request = builder.header(DRAFT02_HEADER, "1").body(()).map_err(|e| Error::argument(e.to_string()))?;
        request.extensions_mut().insert(Protocol::WEB_TRANSPORT);
        let outcome = async {
            let mut stream = requests.send_request(request).await?;
            let response = stream.recv_response().await?;
            Ok::<_, h3::error::StreamError>((stream, response))
        }
        .await;
        match outcome {
            Ok(r) => return Ok(Some(r)),
            Err(h3::error::StreamError::RemoteTerminate { code, .. }) => {
                resets.push(code.to_string());
                if code != h3::error::Code::H3_SETTINGS_ERROR {
                    return Ok(None);
                }
                if attempt < SETTINGS_ATTEMPTS {
                    tokio::time::sleep(Duration::from_millis((20u64 << (attempt - 1)).min(500))).await;
                }
            }
            Err(e) => return Err(Error::classify(&e, PQC_E_PROTOCOL)),
        }
    }
    Ok(None)
}

impl Session {
    /// Opens a session: a new QUIC connection, then the extended CONNECT request. Non-2xx responses are errors.
    ///
    /// Kestrel validates a CONNECT against the client's SETTINGS as received so far, without waiting for them, and
    /// processes the control stream and request streams independently; a busy server can reset a CONNECT that
    /// overtook the SETTINGS (H3_SETTINGS_ERROR, retried on the same connection) or reset it some other way before
    /// responding (retried on a new connection). A CONNECT reset before any response started no session, so trying
    /// again is safe. All attempts share the client's timeout.
    pub async fn connect(client: &Client, uri: Uri, headers: http::HeaderMap) -> Result<(Arc<Self>, http::response::Parts), Error> {
        let host = host_of(&uri)?.to_owned();
        let port = https_port(&uri)?;
        let deadline = tokio::time::Instant::now() + client.timeout();
        let timed_out = |resets: &[String]| {
            let mut message = String::from("the WebTransport session request timed out");
            if !resets.is_empty() {
                message.push_str(&format!(" (CONNECT reset before a response: {})", resets.join(", ")));
            }
            Error::new(PQC_E_TIMEOUT, message)
        };
        let mut resets = Vec::new();

        for connection_attempt in 1..=CONNECTION_ATTEMPTS {
            let established = tokio::time::timeout_at(deadline, async {
                let connection = client.quic_connect(&host, port).await?;
                let (mut driver, requests) = h3_builder()
                    .build(h3_quinn::Connection::new(connection.clone()))
                    .await
                    .map_err(|e| Error::classify(&e, PQC_E_PROTOCOL))?;
                tokio::spawn(async move {
                    let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
                });
                Ok::<_, Error>((connection, requests))
            })
            .await;
            let (connection, mut requests) = match established {
                Ok(r) => r?,
                Err(_) => return Err(timed_out(&resets)),
            };

            let outcome = tokio::time::timeout_at(deadline, request_session(&mut requests, &uri, &headers, &mut resets)).await;
            let (stream, response) = match outcome {
                Ok(Ok(Some(r))) => r,
                Ok(Ok(None)) => {
                    connection.close(H3_NO_ERROR.into(), b"");
                    if connection_attempt < CONNECTION_ATTEMPTS {
                        tokio::time::sleep(Duration::from_millis(50 * u64::from(connection_attempt))).await;
                    }
                    continue;
                }
                Ok(Err(e)) => {
                    connection.close(H3_NO_ERROR.into(), b"");
                    return Err(e);
                }
                Err(_) => {
                    connection.close(H3_NO_ERROR.into(), b"");
                    return Err(timed_out(&resets));
                }
            };
            return Self::establish(connection, requests, stream, response);
        }
        Err(Error::new(
            PQC_E_PROTOCOL,
            format!("the server reset the WebTransport session request before responding, {} times: {}", resets.len(), resets.join(", ")),
        ))
    }

    fn establish(
        connection: quinn::Connection,
        requests: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
        stream: h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
        response: http::Response<()>,
    ) -> Result<(Arc<Self>, http::response::Parts), Error> {
        let (parts, ()) = response.into_parts();
        if !parts.status.is_success() {
            connection.close(H3_NO_ERROR.into(), b"");
            return Err(Error::new(PQC_E_PROTOCOL, format!("the server refused the WebTransport session: {}", parts.status))
                .with_aux(u64::from(parts.status.as_u16())));
        }

        let session_id = stream.id().into_inner();
        let (send, mut receive) = stream.split();
        let session = Arc::new(Self {
            connection: connection.clone(),
            session_id,
            connect: Mutex::new(Some(send)),
            closed: watch::channel(None).0,
            _requests: requests,
        });
        // The session lives as long as the CONNECT stream (draft-02 sends nothing else on it) and the connection.
        let watcher = Arc::downgrade(&session);
        tokio::spawn(async move {
            let ended = tokio::select! {
                r = async { loop { match receive.recv_data().await { Ok(Some(_)) => continue, Ok(None) => break Error::new(PQC_OK, "the server ended the session"), Err(e) => break Error::new(PQC_E_CLOSED, format!("the session stream failed: {e}")) } } } => r,
                e = connection.closed() => Error::from_quinn_connection(&e),
            };
            if let Some(session) = watcher.upgrade() {
                session.end(ended);
            }
        });
        Ok((session, parts))
    }

    fn end(&self, reason: Error) {
        self.closed.send_if_modified(|c| {
            if c.is_none() {
                *c = Some(reason);
                true
            } else {
                false
            }
        });
    }

    fn check_open(&self) -> Result<(), Error> {
        match &*self.closed.borrow() {
            None => Ok(()),
            Some(e) => Err(Error::new(PQC_E_CLOSED, format!("the session has ended: {}", e.message))),
        }
    }

    fn header(&self, kind: u64) -> Bytes {
        let mut header = BytesMut::with_capacity(16);
        encode_varint(&mut header, kind);
        encode_varint(&mut header, self.session_id);
        header.freeze()
    }

    pub async fn open_stream(&self, bidirectional: bool) -> Result<Arc<Stream>, Error> {
        self.check_open()?;
        let quic = |e: quinn::ConnectionError| Error::from_quinn_connection(&e);
        let write = |e: quinn::WriteError| super::stream::quinn_write_error(e);
        if bidirectional {
            let (mut send, receive) = self.connection.open_bi().await.map_err(quic)?;
            send.write_all(&self.header(WEBTRANSPORT_BIDI_SIGNAL)).await.map_err(write)?;
            let id = quinn::VarInt::from(send.id()).into_inner();
            Ok(Stream::new(Some(Source::Quic(receive)), Some(Sink::Quic(send)), id))
        } else {
            let mut send = self.connection.open_uni().await.map_err(quic)?;
            send.write_all(&self.header(WEBTRANSPORT_UNI_STREAM)).await.map_err(write)?;
            let id = quinn::VarInt::from(send.id()).into_inner();
            Ok(Stream::new(None, Some(Sink::Quic(send)), id))
        }
    }

    /// The next bidirectional stream the server opened for this session; streams of other sessions are refused.
    pub async fn accept_stream(&self) -> Result<Arc<Stream>, Error> {
        let mut closed = self.closed.subscribe();
        loop {
            self.check_open()?;
            let (mut send, mut receive) = tokio::select! {
                r = self.connection.accept_bi() => r.map_err(|e| Error::from_quinn_connection(&e))?,
                _ = closed.wait_for(Option::is_some) => continue,
            };
            let header = async { Ok::<_, Error>((read_varint(&mut receive).await?, read_varint(&mut receive).await?)) };
            match header.await {
                Ok((WEBTRANSPORT_BIDI_SIGNAL, id)) if id == self.session_id => {
                    let stream_id = quinn::VarInt::from(receive.id()).into_inner();
                    return Ok(Stream::new(Some(Source::Quic(receive)), Some(Sink::Quic(send)), stream_id));
                }
                _ => {
                    // H3_STREAM_CREATION_ERROR: not a stream of this session.
                    let _ = send.reset(quinn::VarInt::from_u32(0x103));
                    let _ = receive.stop(quinn::VarInt::from_u32(0x103));
                }
            }
        }
    }

    pub fn max_datagram_size(&self) -> usize {
        let prefix = {
            let mut b = BytesMut::new();
            encode_varint(&mut b, self.session_id / 4);
            b.len()
        };
        self.connection.max_datagram_size().map_or(0, |m| m.saturating_sub(prefix))
    }

    pub async fn send_datagram(&self, payload: &[u8]) -> Result<(), Error> {
        self.check_open()?;
        let mut datagram = BytesMut::with_capacity(payload.len() + 8);
        encode_varint(&mut datagram, self.session_id / 4);
        datagram.extend_from_slice(payload);
        self.connection.send_datagram_wait(datagram.freeze()).await.map_err(|e| match e {
            quinn::SendDatagramError::ConnectionLost(c) => Error::from_quinn_connection(&c),
            quinn::SendDatagramError::TooLarge => {
                Error::argument(format!("the datagram exceeds the maximum size ({})", self.max_datagram_size()))
            }
            other => Error::new(PQC_E_PROTOCOL, other.to_string()),
        })
    }

    pub async fn receive_datagram(&self) -> Result<Bytes, Error> {
        let mut closed = self.closed.subscribe();
        loop {
            self.check_open()?;
            let mut datagram = tokio::select! {
                r = self.connection.read_datagram() => r.map_err(|e| Error::from_quinn_connection(&e))?,
                _ = closed.wait_for(Option::is_some) => continue,
            };
            if decode_varint(&mut datagram) == Some(self.session_id / 4) {
                return Ok(datagram);
            }
        }
    }

    /// Completes when the session ends: PQC_OK for a clean end, otherwise the error.
    pub async fn closed(&self) -> Error {
        let mut closed = self.closed.subscribe();
        let reason = closed.wait_for(Option::is_some).await.map(|c| c.clone()).ok().flatten();
        reason.unwrap_or_else(|| Error::new(PQC_E_CLOSED, "the session was released"))
    }

    /// Ends the session: finishes the CONNECT stream, then closes the connection with `code` (0 = H3_NO_ERROR).
    pub async fn close(&self, code: u32) {
        if let Some(mut send) = self.connect.lock().await.take() {
            let _ = send.finish().await;
        }
        self.end(Error::new(PQC_OK, "the session was closed locally"));
        let code = if code == 0 { H3_NO_ERROR } else { code };
        self.connection.close(code.into(), b"");
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.connection.close(H3_NO_ERROR.into(), b"");
    }
}

// ------------------------------------------------------------------------------------------------- exports

/// Opens a WebTransport session to `uri` (https) with extra request headers (blob). Completion: status = HTTP status
/// code, handle = the session, data = response header blob. A refusal (non-2xx) fails with PQC_E_PROTOCOL and aux =
/// the status code.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqc_webtransport_connect(
    client: *const c_void,
    uri: *const u8,
    uri_length: usize,
    headers: *const u8,
    headers_length: usize,
    callback: CompletionFn,
    context: *mut c_void,
) {
    let completion = Completion::new(callback, context);
    let prepared = (|| -> Result<_, Error> {
        let client = unsafe { handle_ref::<Client>(client) }?;
        let uri: Uri = unsafe { str_arg(uri, uri_length) }?.parse().map_err(|_| Error::argument("invalid URI"))?;
        https_port(&uri)?;
        host_of(&uri)?;
        let headers = headers_from_blob(unsafe { bytes_arg(headers, headers_length) })?;
        Ok((client, uri, headers))
    })();
    let (client, uri, headers) = match prepared {
        Ok(p) => p,
        Err(e) => return completion.fail(&e),
    };
    runtime().spawn(async move {
        match Session::connect(&client, uri, headers).await {
            Ok((session, parts)) => {
                let mut blob = BlobWriter::default();
                blob.headers(&parts.headers);
                completion.complete(i64::from(parts.status.as_u16()), session.session_id, into_handle(session), &blob.0);
            }
            Err(e) => completion.fail(&e),
        }
    });
}

/// Opens a stream (bidirectional unless `bidirectional` is 0). Completion: handle = the stream, aux = its ID.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqc_webtransport_open_stream(
    session: *const c_void,
    bidirectional: i32,
    callback: CompletionFn,
    context: *mut c_void,
) {
    let completion = Completion::new(callback, context);
    let session = match unsafe { handle_ref::<Session>(session) } {
        Ok(s) => s,
        Err(e) => return completion.fail(&e),
    };
    runtime().spawn(async move {
        match session.open_stream(bidirectional != 0).await {
            Ok(stream) => {
                let id = stream.id;
                completion.complete(PQC_OK, id, into_handle(stream), &[]);
            }
            Err(e) => completion.fail(&e),
        }
    });
}

/// Accepts the next bidirectional stream the server opened. Completion: handle = the stream, aux = its ID; fails
/// with PQC_E_CLOSED once the session has ended.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqc_webtransport_accept_stream(session: *const c_void, callback: CompletionFn, context: *mut c_void) {
    let completion = Completion::new(callback, context);
    let session = match unsafe { handle_ref::<Session>(session) } {
        Ok(s) => s,
        Err(e) => return completion.fail(&e),
    };
    runtime().spawn(async move {
        match session.accept_stream().await {
            Ok(stream) => {
                let id = stream.id;
                completion.complete(PQC_OK, id, into_handle(stream), &[]);
            }
            Err(e) => completion.fail(&e),
        }
    });
}

/// Sends a datagram (copied before returning), waiting for congestion-control room.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqc_webtransport_send_datagram(
    session: *const c_void,
    data: *const u8,
    length: usize,
    callback: CompletionFn,
    context: *mut c_void,
) {
    let completion = Completion::new(callback, context);
    let session = match unsafe { handle_ref::<Session>(session) } {
        Ok(s) => s,
        Err(e) => return completion.fail(&e),
    };
    let payload = unsafe { bytes_arg(data, length) }.to_vec();
    runtime().spawn(async move { completion.result(session.send_datagram(&payload).await.map(|()| PQC_OK)) });
}

/// Receives the next datagram of the session. Completion: data = the payload.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqc_webtransport_receive_datagram(session: *const c_void, callback: CompletionFn, context: *mut c_void) {
    let completion = Completion::new(callback, context);
    let session = match unsafe { handle_ref::<Session>(session) } {
        Ok(s) => s,
        Err(e) => return completion.fail(&e),
    };
    runtime().spawn(async move {
        match session.receive_datagram().await {
            Ok(payload) => completion.complete(PQC_OK, 0, std::ptr::null_mut(), &payload),
            Err(e) => completion.fail(&e),
        }
    });
}

/// The largest datagram payload the path currently allows; 0 if the server does not accept datagrams.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqc_webtransport_max_datagram_size(session: *const c_void) -> usize {
    unsafe { handle_ref::<Session>(session) }.map_or(0, |s| s.max_datagram_size())
}

/// Completes when the session ends: status PQC_OK for a clean end (either side), otherwise the error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqc_webtransport_closed(session: *const c_void, callback: CompletionFn, context: *mut c_void) {
    let completion = Completion::new(callback, context);
    let session = match unsafe { handle_ref::<Session>(session) } {
        Ok(s) => s,
        Err(e) => return completion.fail(&e),
    };
    runtime().spawn(async move {
        let reason = session.closed().await;
        if reason.status == PQC_OK {
            completion.ok(PQC_OK);
        } else {
            completion.fail(&reason);
        }
    });
}

/// Ends the session (finishes the CONNECT stream and closes its connection with `code`, 0 = H3_NO_ERROR).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqc_webtransport_close(session: *const c_void, code: u32, callback: CompletionFn, context: *mut c_void) {
    let completion = Completion::new(callback, context);
    let session = match unsafe { handle_ref::<Session>(session) } {
        Ok(s) => s,
        Err(e) => return completion.fail(&e),
    };
    runtime().spawn(async move {
        session.close(code).await;
        completion.ok(PQC_OK);
    });
}

/// Releases the session: ends it (pending accepts and receives fail with PQC_E_CLOSED) and closes its connection
/// with H3_NO_ERROR. Streams already handed out are aborted with the connection.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqc_webtransport_free(session: *const c_void) {
    if let Ok(s) = unsafe { handle_ref::<Session>(session) } {
        s.end(Error::new(PQC_OK, "the session was released"));
        s.connection.close(H3_NO_ERROR.into(), b"");
    }
    unsafe { free_handle::<Session>(session) }
}
