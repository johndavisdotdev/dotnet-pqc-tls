//! One duplex byte stream type for everything that crosses to .NET:
//! an HTTP exchange (request body out, response body in), a TLS-over-TCP server connection, and a QUIC stream.
//! Each direction is optional (a unidirectional QUIC stream has one).

use std::ffi::c_void;
use std::sync::Arc;

use bytes::{Buf, Bytes};
use http::HeaderMap;
use http_body::Frame;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Mutex, mpsc, watch};
use tokio_util::sync::CancellationToken;

use super::*;

/// Where a body's trailers stand.
#[derive(Clone, Debug)]
pub enum Trailers {
    Pending,
    Done(Option<HeaderMap>),
    Failed(String),
}

pub type TrailersSender = Arc<watch::Sender<Trailers>>;

pub enum Source {
    Io(Box<dyn AsyncRead + Send + Unpin>),
    Quic(quinn::RecvStream),
    Hyper(HyperBody),
    H3(H3Body),
}

pub enum Sink {
    Io(Box<dyn AsyncWrite + Send + Unpin>),
    Quic(quinn::SendStream),
    /// An HTTP request body, consumed by hyper or by the HTTP/3 pump.
    Channel(mpsc::Sender<Result<Frame<Bytes>, std::io::Error>>),
}

pub struct Stream {
    source: Mutex<Option<Source>>,
    /// For HTTP exchanges: None until the response arrives (then Ok), or Err if the request failed. Reads wait on it.
    source_ready: watch::Sender<Option<Result<(), String>>>,
    sink: Mutex<Option<Sink>>,
    read_cancel: CancellationToken,
    write_cancel: CancellationToken,
    trailers: TrailersSender,
    /// QUIC stream ID; 0 otherwise.
    pub id: u64,
}

impl Stream {
    pub fn new(source: Option<Source>, sink: Option<Sink>, id: u64) -> Arc<Self> {
        Arc::new(Self {
            source: Mutex::new(source),
            source_ready: watch::channel(Some(Ok(()))).0,
            sink: Mutex::new(sink),
            read_cancel: CancellationToken::new(),
            write_cancel: CancellationToken::new(),
            trailers: Arc::new(watch::channel(Trailers::Done(None)).0),
            id,
        })
    }

    /// A stream whose read side (an HTTP response body) arrives later, through [`Stream::set_source`].
    pub fn new_http(sink: Sink) -> Arc<Self> {
        Arc::new(Self {
            source: Mutex::new(None),
            source_ready: watch::channel(None).0,
            sink: Mutex::new(Some(sink)),
            read_cancel: CancellationToken::new(),
            write_cancel: CancellationToken::new(),
            trailers: Arc::new(watch::channel(Trailers::Pending).0),
            id: 0,
        })
    }

    pub fn trailers_sender(&self) -> TrailersSender {
        self.trailers.clone()
    }

    pub async fn set_source(&self, source: Source) {
        *self.source.lock().await = Some(source);
        self.source_ready.send_replace(Some(Ok(())));
    }

    pub fn fail_trailers(&self, message: &str) {
        self.source_ready.send_if_modified(|s| {
            if s.is_none() {
                *s = Some(Err(message.to_owned()));
                true
            } else {
                false
            }
        });
        self.trailers.send_if_modified(|t| match t {
            Trailers::Pending => {
                *t = Trailers::Failed(message.to_owned());
                true
            }
            _ => false,
        });
    }

    pub async fn read(&self, buffer: &mut [u8]) -> Result<usize, Error> {
        if self.read_cancel.is_cancelled() {
            return Err(Error::aborted());
        }
        // An HTTP response body: wait for the response.
        let mut ready = self.source_ready.subscribe();
        let state = tokio::select! {
            r = ready.wait_for(Option::is_some) => r.map(|s| s.clone()).ok().flatten(),
            _ = self.read_cancel.cancelled() => return Err(Error::aborted()),
        };
        if let Some(Err(message)) = state {
            return Err(Error::new(PQC_E_ABORTED, format!("the request failed: {message}")));
        }
        let mut guard = tokio::select! {
            g = self.source.lock() => g,
            _ = self.read_cancel.cancelled() => return Err(Error::aborted()),
        };
        let source = guard.as_mut().ok_or_else(|| Error::new(PQC_E_CLOSED, "the stream has no readable side"))?;
        tokio::select! {
            r = source.read(buffer) => r,
            _ = self.read_cancel.cancelled() => Err(Error::aborted()),
        }
    }

    pub async fn write(&self, data: &[u8]) -> Result<(), Error> {
        let mut guard = tokio::select! {
            g = self.sink.lock() => g,
            _ = self.write_cancel.cancelled() => return Err(Error::aborted()),
        };
        let sink = guard.as_mut().ok_or_else(|| Error::new(PQC_E_CLOSED, "the stream has no writable side"))?;
        tokio::select! {
            r = sink.write(data) => r,
            _ = self.write_cancel.cancelled() => Err(Error::aborted()),
        }
    }

    /// Ends the write side gracefully (FIN / close_notify / end of request body, with optional trailers).
    pub async fn finish(&self, trailers: Option<HeaderMap>) -> Result<(), Error> {
        let mut guard = tokio::select! {
            g = self.sink.lock() => g,
            _ = self.write_cancel.cancelled() => return Err(Error::aborted()),
        };
        match guard.take() {
            Some(mut sink) => sink.finish(trailers).await,
            None => Ok(()), // already finished or aborted
        }
    }

    /// Abandons the read side: QUIC STOP_SENDING with `code`, or dropping the body/connection half.
    pub fn abort_read(self: &Arc<Self>, code: u64) {
        self.read_cancel.cancel();
        let this = self.clone();
        runtime().spawn(async move {
            if let Some(mut source) = this.source.lock().await.take() {
                source.abort(code);
            }
            this.fail_trailers("the response body was aborted");
        });
    }

    /// Abandons the write side: QUIC RESET_STREAM with `code`, or failing the HTTP request body.
    pub fn abort_write(self: &Arc<Self>, code: u64) {
        self.write_cancel.cancel();
        let this = self.clone();
        runtime().spawn(async move {
            if let Some(sink) = this.sink.lock().await.take() {
                sink.abort(code).await;
            }
        });
    }
}

impl Source {
    async fn read(&mut self, buffer: &mut [u8]) -> Result<usize, Error> {
        if buffer.is_empty() {
            return Ok(0);
        }
        match self {
            Source::Io(io) => io.read(buffer).await.map_err(Error::from_io),
            Source::Quic(recv) => match recv.read(buffer).await {
                Ok(Some(n)) => Ok(n),
                Ok(None) => Ok(0),
                Err(e) => Err(quinn_read_error(e)),
            },
            Source::Hyper(body) => body.read(buffer).await,
            Source::H3(body) => body.read(buffer).await,
        }
    }

    fn abort(&mut self, code: u64) {
        match self {
            Source::Quic(recv) => {
                let _ = recv.stop(quinn::VarInt::from_u64(code).unwrap_or(quinn::VarInt::MAX));
            }
            Source::H3(body) => body.stream.stop_sending(h3::error::Code::from(code)),
            Source::Io(_) | Source::Hyper(_) => {} // dropped by the caller
        }
    }
}

impl Sink {
    async fn write(&mut self, data: &[u8]) -> Result<(), Error> {
        match self {
            Sink::Io(io) => {
                io.write_all(data).await.map_err(Error::from_io)?;
                // TLS buffers records until flushed.
                io.flush().await.map_err(Error::from_io)
            }
            Sink::Quic(send) => send.write_all(data).await.map_err(quinn_write_error),
            Sink::Channel(tx) => tx
                .send(Ok(Frame::data(Bytes::copy_from_slice(data))))
                .await
                .map_err(|_| Error::new(PQC_E_CLOSED, "the request body is no longer being sent")),
        }
    }

    async fn finish(&mut self, trailers: Option<HeaderMap>) -> Result<(), Error> {
        match self {
            Sink::Io(io) => io.shutdown().await.map_err(Error::from_io),
            Sink::Quic(send) => send.finish().map_err(|_| Error::new(PQC_E_CLOSED, "the stream was already closed")),
            Sink::Channel(tx) => {
                if let Some(t) = trailers {
                    tx.send(Ok(Frame::trailers(t)))
                        .await
                        .map_err(|_| Error::new(PQC_E_CLOSED, "the request body is no longer being sent"))?;
                }
                Ok(()) // dropping the sender ends the body
            }
        }
    }

    async fn abort(self, code: u64) {
        match self {
            Sink::Quic(mut send) => {
                let _ = send.reset(quinn::VarInt::from_u64(code).unwrap_or(quinn::VarInt::MAX));
            }
            Sink::Channel(tx) => {
                let _ = tx
                    .send(Err(std::io::Error::new(std::io::ErrorKind::ConnectionAborted, format!("request body aborted ({code})"))))
                    .await;
            }
            Sink::Io(mut io) => {
                let _ = io.shutdown().await;
            }
        }
    }
}

pub fn quinn_read_error(e: quinn::ReadError) -> Error {
    use quinn::ReadError as E;
    match e {
        E::Reset(code) => Error::new(PQC_E_RESET, format!("the peer reset the stream ({code})")).with_aux(code.into_inner()),
        E::ConnectionLost(c) => Error::from_quinn_connection(&c),
        E::ClosedStream => Error::new(PQC_E_CLOSED, "the stream is closed"),
        other => Error::new(PQC_E_IO, other.to_string()),
    }
}

pub fn quinn_write_error(e: quinn::WriteError) -> Error {
    use quinn::WriteError as E;
    match e {
        E::Stopped(code) => Error::new(PQC_E_RESET, format!("the peer stopped reading the stream ({code})")).with_aux(code.into_inner()),
        E::ConnectionLost(c) => Error::from_quinn_connection(&c),
        E::ClosedStream => Error::new(PQC_E_CLOSED, "the stream is closed"),
        other => Error::new(PQC_E_IO, other.to_string()),
    }
}

// ------------------------------------------------------------------------------------------------- HTTP bodies

/// Copies from `pending` into `buffer`; returns the count.
fn drain(pending: &mut Bytes, buffer: &mut [u8]) -> usize {
    let n = pending.len().min(buffer.len());
    buffer[..n].copy_from_slice(&pending[..n]);
    pending.advance(n);
    n
}

/// A hyper (HTTP/1.1, HTTP/2) response body.
pub struct HyperBody {
    body: hyper::body::Incoming,
    pending: Bytes,
    done: bool,
    trailers: TrailersSender,
}

impl HyperBody {
    pub fn new(body: hyper::body::Incoming, trailers: TrailersSender) -> Self {
        Self { body, pending: Bytes::new(), done: false, trailers }
    }

    async fn read(&mut self, buffer: &mut [u8]) -> Result<usize, Error> {
        use http_body_util::BodyExt;
        loop {
            if !self.pending.is_empty() {
                return Ok(drain(&mut self.pending, buffer));
            }
            if self.done {
                return Ok(0);
            }
            match self.body.frame().await {
                None => {
                    self.done = true;
                    self.trailers.send_replace(Trailers::Done(None));
                }
                Some(Err(e)) => {
                    let error = Error::classify(&e, PQC_E_PROTOCOL);
                    self.trailers.send_replace(Trailers::Failed(error.message.clone()));
                    return Err(error);
                }
                Some(Ok(frame)) => match frame.into_data() {
                    Ok(data) => self.pending = data,
                    Err(frame) => {
                        if let Ok(t) = frame.into_trailers() {
                            self.done = true;
                            self.trailers.send_replace(Trailers::Done(Some(t)));
                        }
                    }
                },
            }
        }
    }
}

impl Drop for HyperBody {
    fn drop(&mut self) {
        if !self.done {
            self.trailers.send_if_modified(|t| match t {
                Trailers::Pending => {
                    *t = Trailers::Failed("the response body was not read to the end".into());
                    true
                }
                _ => false,
            });
        }
    }
}

/// An HTTP/3 response body.
pub struct H3Body {
    stream: h3::client::RequestStream<h3_quinn::RecvStream, Bytes>,
    pending: Bytes,
    done: bool,
    trailers: TrailersSender,
}

impl H3Body {
    pub fn new(stream: h3::client::RequestStream<h3_quinn::RecvStream, Bytes>, trailers: TrailersSender) -> Self {
        Self { stream, pending: Bytes::new(), done: false, trailers }
    }

    async fn read(&mut self, buffer: &mut [u8]) -> Result<usize, Error> {
        loop {
            if !self.pending.is_empty() {
                return Ok(drain(&mut self.pending, buffer));
            }
            if self.done {
                return Ok(0);
            }
            let result = match self.stream.recv_data().await {
                Ok(Some(mut data)) => {
                    self.pending = data.copy_to_bytes(data.remaining());
                    continue;
                }
                Ok(None) => self.stream.recv_trailers().await,
                Err(e) => Err(e),
            };
            match result {
                Ok(t) => {
                    self.done = true;
                    self.trailers.send_replace(Trailers::Done(t));
                }
                Err(e) => {
                    let error = Error::classify(&e, PQC_E_PROTOCOL);
                    self.trailers.send_replace(Trailers::Failed(error.message.clone()));
                    return Err(error);
                }
            }
        }
    }
}

impl Drop for H3Body {
    fn drop(&mut self) {
        if !self.done {
            self.trailers.send_if_modified(|t| match t {
                Trailers::Pending => {
                    *t = Trailers::Failed("the response body was not read to the end".into());
                    true
                }
                _ => false,
            });
        }
    }
}

// ------------------------------------------------------------------------------------------------- C ABI

/// Reads up to `length` bytes into `buffer`. Completion status: bytes read (0 = end of stream) or an error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqc_stream_read(
    stream: *const c_void,
    buffer: *mut u8,
    length: usize,
    callback: CompletionFn,
    context: *mut c_void,
) {
    let completion = Completion::new(callback, context);
    let stream = match unsafe { handle_ref::<Stream>(stream) } {
        Ok(s) => s,
        Err(e) => return completion.fail(&e),
    };
    let buffer = SendPtr(buffer);
    runtime().spawn(async move {
        let buffer = buffer;
        // SAFETY: the caller keeps `buffer` valid and pinned until the completion.
        let slice = if length == 0 { &mut [][..] } else { unsafe { std::slice::from_raw_parts_mut(buffer.0, length) } };
        completion.result(stream.read(slice).await.map(|n| n as i64));
    });
}

/// Writes all of `buffer`. Completion status: 0 or an error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqc_stream_write(
    stream: *const c_void,
    buffer: *const u8,
    length: usize,
    callback: CompletionFn,
    context: *mut c_void,
) {
    let completion = Completion::new(callback, context);
    let stream = match unsafe { handle_ref::<Stream>(stream) } {
        Ok(s) => s,
        Err(e) => return completion.fail(&e),
    };
    let buffer = SendPtr(buffer as *mut u8);
    runtime().spawn(async move {
        let buffer = buffer;
        // SAFETY: as in pqc_stream_read.
        let slice = unsafe { bytes_arg(buffer.0, length) };
        completion.result(stream.write(slice).await.map(|()| 0));
    });
}

/// Ends the write side gracefully, sending `trailers` (a header blob; HTTP request bodies only) if not empty.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqc_stream_finish(
    stream: *const c_void,
    trailers: *const u8,
    trailers_length: usize,
    callback: CompletionFn,
    context: *mut c_void,
) {
    let completion = Completion::new(callback, context);
    let stream = match unsafe { handle_ref::<Stream>(stream) } {
        Ok(s) => s,
        Err(e) => return completion.fail(&e),
    };
    let trailers = match unsafe { bytes_arg(trailers, trailers_length) } {
        [] => None,
        blob => match headers_from_blob(blob) {
            Ok(t) => Some(t),
            Err(e) => return completion.fail(&e),
        },
    };
    runtime().spawn(async move { completion.result(stream.finish(trailers).await.map(|()| 0)) });
}

/// Completes when the response body has ended: status 1 with a header blob of trailers, 0 when there were none.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqc_stream_trailers(stream: *const c_void, callback: CompletionFn, context: *mut c_void) {
    let completion = Completion::new(callback, context);
    let stream = match unsafe { handle_ref::<Stream>(stream) } {
        Ok(s) => s,
        Err(e) => return completion.fail(&e),
    };
    let mut rx = stream.trailers.subscribe();
    drop(stream);
    runtime().spawn(async move {
        let state = match rx.wait_for(|t| !matches!(t, Trailers::Pending)).await {
            Ok(t) => t.clone(),
            Err(_) => Trailers::Failed("the response was abandoned".into()),
        };
        match state {
            Trailers::Done(Some(t)) => {
                let mut blob = BlobWriter::default();
                blob.headers(&t);
                completion.complete(1, 0, std::ptr::null_mut(), &blob.0)
            }
            Trailers::Done(None) | Trailers::Pending => completion.ok(0),
            Trailers::Failed(m) => completion.fail(&Error::new(PQC_E_ABORTED, m)),
        }
    });
}

/// Abandons the read side (QUIC: STOP_SENDING with `code`). Pending reads complete with PQC_E_ABORTED.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqc_stream_abort_read(stream: *const c_void, code: u64) {
    if let Ok(s) = unsafe { handle_ref::<Stream>(stream) } {
        s.abort_read(code);
    }
}

/// Abandons the write side (QUIC: RESET_STREAM with `code`). Pending writes complete with PQC_E_ABORTED.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqc_stream_abort_write(stream: *const c_void, code: u64) {
    if let Ok(s) = unsafe { handle_ref::<Stream>(stream) } {
        s.abort_write(code);
    }
}

/// The QUIC stream ID (0 for other streams).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqc_stream_id(stream: *const c_void) -> u64 {
    unsafe { handle_ref::<Stream>(stream) }.map(|s| s.id).unwrap_or(0)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqc_stream_free(stream: *const c_void) {
    unsafe { free_handle::<Stream>(stream) }
}
