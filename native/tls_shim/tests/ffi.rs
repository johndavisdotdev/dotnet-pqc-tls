//! The C ABI end to end: an HTTP/1.1 exchange through pqc_tcp_* and pqc_client_*, and the HTTP/3 client path
//! against an h3 server using the same QUIC policy.
mod common;

use std::ffi::c_void;
use std::sync::mpsc;
use std::time::Duration;

use bytes::{Buf, Bytes};
use common::*;
use pqctls::ffi::{self, client::*, server::*, stream::*};

#[derive(Debug)]
struct Done {
    status: i64,
    aux: u64,
    handle: *const c_void,
    data: Vec<u8>,
}
unsafe impl Send for Done {}

unsafe extern "C" fn on_done(ctx: *mut c_void, status: i64, aux: u64, handle: *mut c_void, data: *const u8, len: usize) {
    let tx = unsafe { Box::from_raw(ctx as *mut mpsc::Sender<Done>) };
    let data = if len == 0 { vec![] } else { unsafe { std::slice::from_raw_parts(data, len) }.to_vec() };
    let _ = tx.send(Done { status, aux, handle, data });
}

/// Returns (callback context, receiver) for one completion.
fn op() -> (*mut c_void, mpsc::Receiver<Done>) {
    let (tx, rx) = mpsc::channel();
    (Box::into_raw(Box::new(tx)) as *mut c_void, rx)
}

fn wait(rx: mpsc::Receiver<Done>) -> Done {
    rx.recv_timeout(Duration::from_secs(20)).expect("completion")
}

fn blob(fields: &[&[u8]]) -> Vec<u8> {
    let mut w = ffi::BlobWriter::default();
    for f in fields {
        w.field(f);
    }
    w.0
}

fn pairs(data: &[u8]) -> Vec<(String, Vec<u8>)> {
    ffi::read_blob(data).unwrap().chunks(2).map(|p| (String::from_utf8(p[0].to_vec()).unwrap(), p[1].to_vec())).collect()
}

struct Options {
    anchors: Vec<u8>,
    chain: Vec<u8>,
    key: Vec<u8>,
    alpn: Vec<u8>,
}

impl Options {
    fn server(alpn: &[&[u8]]) -> Self {
        Self {
            anchors: blob(&[&certs("root.crt.pem")[0]]),
            chain: blob(&[&certs("server.crt.pem")[0]]),
            key: key("server.key.pem"),
            alpn: blob(alpn),
        }
    }
    fn client() -> Self {
        Self { anchors: blob(&[&certs("root.crt.pem")[0]]), chain: vec![], key: vec![], alpn: vec![] }
    }
    fn raw(&self) -> ffi::PqcTlsOptions {
        ffi::PqcTlsOptions {
            trust_anchors: self.anchors.as_ptr(),
            trust_anchors_length: self.anchors.len(),
            certificate_chain: self.chain.as_ptr(),
            certificate_chain_length: self.chain.len(),
            private_key: self.key.as_ptr(),
            private_key_length: self.key.len(),
            alpn: self.alpn.as_ptr(),
            alpn_length: self.alpn.len(),
            client_auth: 0,
            timeout_ms: 0,
            insecure: 0,
            key_exchange: 0,
        }
    }
}

fn read_all(stream: *const c_void) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = vec![0u8; 4096];
    loop {
        let (ctx, rx) = op();
        unsafe { pqc_stream_read(stream, buf.as_mut_ptr(), buf.len(), on_done, ctx) };
        let d = wait(rx);
        assert!(d.status >= 0, "read failed: {}", String::from_utf8_lossy(&d.data));
        if d.status == 0 {
            return out;
        }
        out.extend_from_slice(&buf[..d.status as usize]);
    }
}

fn send(client: *const c_void, method: &str, uri: &str, headers: &[&[u8]], version: u32, policy: u32, body: bool) -> (*const c_void, mpsc::Receiver<Done>) {
    let headers = blob(headers);
    let request = PqcRequest {
        method: method.as_ptr(),
        method_length: method.len(),
        uri: uri.as_ptr(),
        uri_length: uri.len(),
        headers: headers.as_ptr(),
        headers_length: headers.len(),
        version,
        version_policy: policy,
        has_body: body as u32,
    };
    let (ctx, rx) = op();
    let stream = unsafe { pqc_client_send(client, &request, on_done, ctx) };
    (stream, rx)
}

fn new_client() -> *const c_void {
    let o = Options::client();
    let raw = o.raw();
    let mut client = std::ptr::null();
    assert_eq!(unsafe { pqc_client_new(&raw, &mut client) }, 0);
    client
}

#[test]
fn http11_over_tcp_listener() {
    init();
    let o = Options::server(&[b"http/1.1"]);
    let raw = o.raw();
    let address = "127.0.0.1:0";
    let mut listener = std::ptr::null();
    assert_eq!(unsafe { pqc_tcp_listen(&raw, address.as_ptr(), address.len(), &mut listener) }, 0);
    let mut buf = [0u8; 64];
    let n = unsafe { pqc_tcp_listener_address(listener, buf.as_mut_ptr(), buf.len()) };
    let port = std::str::from_utf8(&buf[..n]).unwrap().rsplit(':').next().unwrap().to_owned();

    let (actx, arx) = op();
    unsafe { pqc_tcp_accept(listener, on_done, actx) };

    let client = new_client();
    let (exchange, rrx) = send(client, "POST", &format!("https://localhost:{port}/echo"), &[b"x-req", b"1", b"content-length", b"4"], 11, 0, true);
    assert!(!exchange.is_null());
    let (wctx, wrx) = op();
    unsafe { pqc_stream_write(exchange, b"ping".as_ptr(), 4, on_done, wctx) };

    let accepted = wait(arx);
    assert_eq!(accepted.status, 0);
    let info = pairs(&accepted.data);
    assert!(info.contains(&("alpn".into(), b"http/1.1".to_vec())));
    assert!(info.contains(&("key_exchange_group".into(), b"HQC256".to_vec())));
    assert!(info.contains(&("cipher_suite".into(), b"TLS13_AES_256_GCM_SHA384".to_vec())));
    let conn = accepted.handle;

    // Read the request head and the 4-byte body.
    let mut request = Vec::new();
    let mut chunk = vec![0u8; 1024];
    while !(request.windows(4).any(|w| w == b"\r\n\r\n") && request.ends_with(b"ping")) {
        let (ctx, rx) = op();
        unsafe { pqc_stream_read(conn, chunk.as_mut_ptr(), chunk.len(), on_done, ctx) };
        let d = wait(rx);
        assert!(d.status > 0);
        request.extend_from_slice(&chunk[..d.status as usize]);
    }
    assert!(String::from_utf8_lossy(&request).to_lowercase().contains("x-req: 1"));
    assert_eq!(wait(wrx).status, 0);
    let (fctx, frx) = op();
    unsafe { pqc_stream_finish(exchange, std::ptr::null(), 0, on_done, fctx) };
    assert_eq!(wait(frx).status, 0);

    let response = b"HTTP/1.1 201 Created\r\ncontent-length: 5\r\nx-test: yes\r\n\r\nhello";
    let (ctx, rx) = op();
    unsafe { pqc_stream_write(conn, response.as_ptr(), response.len(), on_done, ctx) };
    assert_eq!(wait(rx).status, 0);

    let head = wait(rrx);
    assert_eq!((head.status, head.aux), (201, 11), "{}", String::from_utf8_lossy(&head.data));
    assert!(pairs(&head.data).contains(&("x-test".into(), b"yes".to_vec())));
    // The connection's facts follow the headers as ":tls.*" pairs.
    let facts = pairs(&head.data);
    assert!(facts.contains(&(":tls.protocol".into(), b"TLSv1.3".to_vec())));
    assert!(facts.contains(&(":tls.alpn".into(), b"http/1.1".to_vec())));
    assert!(facts.contains(&(":tls.cipher_suite".into(), b"TLS13_AES_256_GCM_SHA384".to_vec())));
    assert!(facts.contains(&(":tls.key_exchange_group".into(), b"HQC256".to_vec())));
    assert!(facts.contains(&(":tls.peer_certificate".into(), certs("server.crt.pem")[0].to_vec())));
    assert!(facts.iter().any(|(n, v)| n == ":tls.remote" && v.starts_with(b"127.0.0.1:")));
    assert_eq!(read_all(exchange), b"hello");
    let (tctx, trx) = op();
    unsafe { pqc_stream_trailers(exchange, on_done, tctx) };
    assert_eq!(wait(trx).status, 0);

    unsafe {
        pqc_stream_free(exchange);
        pqc_stream_free(conn);
        pqc_tcp_listener_close(listener);
    }
    let (ctx, rx) = op();
    unsafe { pqc_tcp_accept(listener, on_done, ctx) };
    assert_eq!(wait(rx).status, ffi::PQC_E_CLOSED);
    unsafe {
        pqc_tcp_listener_free(listener);
        pqc_client_free(client);
    }
}

#[test]
fn http2_exact_against_http11_only_server_fails() {
    init();
    let o = Options::server(&[b"http/1.1"]);
    let raw = o.raw();
    let address = "127.0.0.1:0";
    let mut listener = std::ptr::null();
    assert_eq!(unsafe { pqc_tcp_listen(&raw, address.as_ptr(), address.len(), &mut listener) }, 0);
    let mut buf = [0u8; 64];
    let n = unsafe { pqc_tcp_listener_address(listener, buf.as_mut_ptr(), buf.len()) };
    let port = std::str::from_utf8(&buf[..n]).unwrap().rsplit(':').next().unwrap().to_owned();
    let client = new_client();
    let (exchange, rx) = send(client, "GET", &format!("https://localhost:{port}/"), &[], 20, 0, false);
    let d = wait(rx);
    assert!(d.status < 0, "expected failure, got {}", d.status);
    unsafe {
        pqc_stream_free(exchange);
        pqc_tcp_listener_free(listener);
        pqc_client_free(client);
    }
}

#[test]
fn invalid_request_fails_synchronously() {
    init();
    let client = new_client();
    let (exchange, rx) = send(client, "GET", "http://localhost/", &[], 11, 0, false);
    assert!(exchange.is_null());
    assert_eq!(wait(rx).status, ffi::PQC_E_ARGUMENT);
    unsafe { pqc_client_free(client) };
}

#[test]
fn http3_client_against_h3_server() {
    init();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let server_config =
        pqctls::tls::quic_server_config(&server_settings(&[b"h3"], pqctls::tls::ClientAuth::None)).unwrap();
    let endpoint = rt.block_on(async { quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap() });
    let port = endpoint.local_addr().unwrap().port();
    rt.spawn(async move {
        let conn = endpoint.accept().await.unwrap().await.unwrap();
        let mut h3 = h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(conn)).await.unwrap();
        while let Ok(Some(resolver)) = h3.accept().await {
            tokio::spawn(async move {
                let (request, mut stream) = resolver.resolve_request().await.unwrap();
                let mut body = Vec::new();
                while let Some(mut chunk) = stream.recv_data().await.unwrap() {
                    body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
                }
                let response = http::Response::builder().status(200).header("x-path", request.uri().path()).body(()).unwrap();
                stream.send_response(response).await.unwrap();
                stream.send_data(Bytes::from(body)).await.unwrap();
                let mut trailers = http::HeaderMap::new();
                trailers.insert("x-trailer", "done".parse().unwrap());
                stream.send_trailers(trailers).await.unwrap();
                stream.finish().await.unwrap();
            });
        }
    });

    let client = new_client();
    let (exchange, rrx) = send(client, "PUT", &format!("https://localhost:{port}/h3"), &[], 30, 0, true);
    let (ctx, rx) = op();
    unsafe { pqc_stream_write(exchange, b"quic body".as_ptr(), 9, on_done, ctx) };
    assert_eq!(wait(rx).status, 0);
    let (ctx, rx) = op();
    unsafe { pqc_stream_finish(exchange, std::ptr::null(), 0, on_done, ctx) };
    assert_eq!(wait(rx).status, 0);
    let head = wait(rrx);
    assert_eq!((head.status, head.aux), (200, 30), "{}", String::from_utf8_lossy(&head.data));
    assert!(pairs(&head.data).contains(&("x-path".into(), b"/h3".to_vec())));
    let facts = pairs(&head.data);
    assert!(facts.contains(&(":tls.alpn".into(), b"h3".to_vec())));
    assert!(facts.contains(&(":tls.protocol".into(), b"TLSv1.3".to_vec())));
    assert!(facts.contains(&(":tls.peer_certificate".into(), certs("server.crt.pem")[0].to_vec())));
    // quinn does not report the negotiated suite, so none is claimed.
    assert!(!facts.iter().any(|(n, _)| n == ":tls.cipher_suite"));
    assert_eq!(read_all(exchange), b"quic body");
    let (ctx, rx) = op();
    unsafe { pqc_stream_trailers(exchange, on_done, ctx) };
    let t = wait(rx);
    assert_eq!(t.status, 1);
    assert_eq!(pairs(&t.data), vec![("x-trailer".into(), b"done".to_vec())]);
    unsafe {
        pqc_stream_free(exchange);
        pqc_client_free(client);
    }
    drop(rt);
}

#[test]
fn http3_or_lower_falls_back_to_tcp() {
    init();
    let o = Options::server(&[b"h2", b"http/1.1"]);
    let raw = o.raw();
    let address = "127.0.0.1:0";
    let mut listener = std::ptr::null();
    assert_eq!(unsafe { pqc_tcp_listen(&raw, address.as_ptr(), address.len(), &mut listener) }, 0);
    let mut buf = [0u8; 64];
    let n = unsafe { pqc_tcp_listener_address(listener, buf.as_mut_ptr(), buf.len()) };
    let port = std::str::from_utf8(&buf[..n]).unwrap().rsplit(':').next().unwrap().to_owned();
    let (actx, arx) = op();
    unsafe { pqc_tcp_accept(listener, on_done, actx) };
    // No QUIC listener on this port: the QUIC attempt fails (ICMP unreachable or timeout) and TCP is used.
    let mut options = Options::client().raw();
    options.timeout_ms = 1500;
    let mut client = std::ptr::null();
    let o2 = Options::client();
    options.trust_anchors = o2.anchors.as_ptr();
    assert_eq!(unsafe { pqc_client_new(&options, &mut client) }, 0);
    let (exchange, rrx) = send(client, "GET", &format!("https://localhost:{port}/"), &[], 30, 1, false);
    let accepted = wait(arx);
    assert!(pairs(&accepted.data).contains(&("alpn".into(), b"h2".to_vec())));
    // Speak just enough HTTP/2 to answer: let hyper's server do it.
    let conn = accepted.handle;
    let _ = (exchange, rrx, conn); // The ALPN shows the TCP fallback chose h2; the HTTP/2 exchange is covered in .NET.
    unsafe {
        pqc_tcp_listener_free(listener);
        pqc_client_free(client);
    }
}

#[test]
fn http3_duplex_response_before_body() {
    init();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let server_config =
        pqctls::tls::quic_server_config(&server_settings(&[b"h3"], pqctls::tls::ClientAuth::None)).unwrap();
    let endpoint = rt.block_on(async { quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap() });
    let port = endpoint.local_addr().unwrap().port();
    rt.spawn(async move {
        let conn = endpoint.accept().await.unwrap().await.unwrap();
        let mut h3 = h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(conn)).await.unwrap();
        while let Ok(Some(resolver)) = h3.accept().await {
            tokio::spawn(async move {
                let (_, mut stream) = resolver.resolve_request().await.unwrap();
                stream.send_response(http::Response::builder().status(200).body(()).unwrap()).await.unwrap();
                while let Some(mut chunk) = stream.recv_data().await.unwrap() {
                    let data = chunk.copy_to_bytes(chunk.remaining());
                    stream.send_data(data).await.unwrap();
                }
                stream.finish().await.unwrap();
            });
        }
    });
    let client = new_client();
    let (exchange, rrx) = send(client, "POST", &format!("https://localhost:{port}/"), &[], 30, 0, true);
    // Read before the response arrives, as PqcTls.Native's pump does.
    let mut buf = [0u8; 16];
    let (rctx, readrx) = op();
    unsafe { pqc_stream_read(exchange, buf.as_mut_ptr(), buf.len(), on_done, rctx) };
    let head = rrx.recv_timeout(Duration::from_secs(5)).expect("response head");
    assert_eq!(head.status, 200, "{}", String::from_utf8_lossy(&head.data));
    let (ctx, rx) = op();
    unsafe { pqc_stream_write(exchange, b"echo".as_ptr(), 4, on_done, ctx) };
    assert_eq!(wait(rx).status, 0);
    assert_eq!(wait(readrx).status, 4);
    unsafe {
        pqc_stream_free(exchange);
        pqc_client_free(client);
    }
    drop(rt);
}

#[test]
fn tcp_server_writes_while_a_read_is_pending() {
    init();
    let o = Options::server(&[b"x"]);
    let raw = o.raw();
    let address = "127.0.0.1:0";
    let mut listener = std::ptr::null();
    assert_eq!(unsafe { pqc_tcp_listen(&raw, address.as_ptr(), address.len(), &mut listener) }, 0);
    let mut buf = [0u8; 64];
    let n = unsafe { pqc_tcp_listener_address(listener, buf.as_mut_ptr(), buf.len()) };
    let addr: std::net::SocketAddr = std::str::from_utf8(&buf[..n]).unwrap().parse().unwrap();
    let (actx, arx) = op();
    unsafe { pqc_tcp_accept(listener, on_done, actx) };

    let rt = tokio::runtime::Runtime::new().unwrap();
    let client = rt.spawn(async move {
        use tokio::io::AsyncReadExt;
        let config = pqctls::tls::client_config(&client_settings(&[b"x"], false)).unwrap();
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut tls = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config))
            .connect("localhost".try_into().unwrap(), tcp)
            .await
            .unwrap();
        let mut got = [0u8; 5];
        tokio::time::timeout(Duration::from_secs(5), tls.read_exact(&mut got)).await.expect("server data").unwrap();
        got
    });
    let conn = wait(arx).handle;
    let mut rbuf = [0u8; 16];
    let (rctx, _readrx) = op();
    unsafe { pqc_stream_read(conn, rbuf.as_mut_ptr(), rbuf.len(), on_done, rctx) };
    std::thread::sleep(Duration::from_millis(50));
    let (ctx, rx) = op();
    unsafe { pqc_stream_write(conn, b"hello".as_ptr(), 5, on_done, ctx) };
    assert_eq!(wait(rx).status, 0);
    assert_eq!(&rt.block_on(client).unwrap(), b"hello");
}

fn varint(value: u64) -> Vec<u8> {
    match value {
        0..=0x3f => vec![value as u8],
        0x40..=0x3fff => (0x4000 | value as u16).to_be_bytes().to_vec(),
        _ => (0x8000_0000 | value as u32).to_be_bytes().to_vec(),
    }
}

/// WebTransport (draft-02) against an h3 server that handles the session by hand: refusal, datagrams both ways, a
/// server-opened bidirectional stream, and the server ending the session.
#[test]
fn webtransport_session_datagrams_server_stream_and_close() {
    use pqctls::ffi::webtransport::*;
    init();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let server_config =
        pqctls::tls::quic_server_config(&server_settings(&[b"h3"], pqctls::tls::ClientAuth::None)).unwrap();
    let endpoint = rt.block_on(async { quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap() });
    let port = endpoint.local_addr().unwrap().port();
    rt.spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let conn = incoming.await.unwrap();
            tokio::spawn(async move {
                let mut h3 = h3::server::builder()
                    .enable_webtransport(true)
                    .enable_extended_connect(true)
                    .enable_datagram(true)
                    .max_webtransport_sessions(1)
                    .build::<_, Bytes>(h3_quinn::Connection::new(conn.clone()))
                    .await
                    .unwrap();
                let Ok(Some(resolver)) = h3.accept().await else { return };
                let (request, mut connect) = resolver.resolve_request().await.unwrap();
                assert_eq!(request.method(), http::Method::CONNECT);
                assert_eq!(request.extensions().get::<h3::ext::Protocol>(), Some(&h3::ext::Protocol::WEB_TRANSPORT));
                assert_eq!(request.headers()["sec-webtransport-http3-draft02"], "1");
                if request.uri().path() == "/refuse" {
                    connect.send_response(http::Response::builder().status(404).body(()).unwrap()).await.unwrap();
                    connect.finish().await.unwrap();
                    // Closing (or dropping) a quinn connection discards undelivered data, so the 404 could be lost:
                    // keep the connection until the client, having read the response, closes it.
                    conn.closed().await;
                    return;
                }
                connect
                    .send_response(
                        http::Response::builder().status(200).header("sec-webtransport-http3-draft", "draft02").body(()).unwrap(),
                    )
                    .await
                    .unwrap();
                let session_id = connect.id().into_inner();
                // Keeps the HTTP/3 connection driven.
                tokio::spawn(async move { while let Ok(Some(_)) = h3.accept().await {} });

                // A server-opened bidirectional stream: send, then read the reply.
                let reply = {
                    let conn = conn.clone();
                    tokio::spawn(async move {
                        let (mut send, mut receive) = conn.open_bi().await.unwrap();
                        let mut header = varint(0x41);
                        header.extend(varint(session_id));
                        send.write_all(&header).await.unwrap();
                        send.write_all(b"from server").await.unwrap();
                        send.finish().unwrap();
                        receive.read_to_end(1024).await.unwrap()
                    })
                };
                let prefix = varint(session_id / 4);
                let mut reply = Some(reply);
                loop {
                    let datagram = conn.read_datagram().await.unwrap();
                    assert!(datagram.starts_with(&prefix));
                    let payload = &datagram[prefix.len()..];
                    let answer: Vec<u8> = match payload {
                        b"bye" => break,
                        b"reply?" => [b"got:".as_slice(), &reply.take().unwrap().await.unwrap()].concat(),
                        other => [b"echo:".as_slice(), other].concat(),
                    };
                    conn.send_datagram(Bytes::from([prefix.clone(), answer].concat())).unwrap();
                }
                connect.finish().await.unwrap();
                tokio::time::sleep(Duration::from_secs(1)).await;
            });
        }
    });

    let client = new_client();
    let connect = |path: &str| {
        let uri = format!("https://localhost:{port}{path}");
        let (ctx, rx) = op();
        unsafe { pqc_webtransport_connect(client, uri.as_ptr(), uri.len(), std::ptr::null(), 0, on_done, ctx) };
        wait(rx)
    };
    let refused = connect("/refuse");
    assert_eq!((refused.status, refused.aux), (ffi::PQC_E_PROTOCOL, 404), "{}", String::from_utf8_lossy(&refused.data));

    let opened = connect("/session");
    assert_eq!(opened.status, 200, "{}", String::from_utf8_lossy(&opened.data));
    assert!(pairs(&opened.data).contains(&("sec-webtransport-http3-draft".into(), b"draft02".to_vec())));
    let session = opened.handle;
    assert!(unsafe { pqc_webtransport_max_datagram_size(session) } > 1000);

    let (ctx, closed) = op();
    unsafe { pqc_webtransport_closed(session, on_done, ctx) };

    let datagram = |payload: &[u8]| {
        let (ctx, rx) = op();
        unsafe { pqc_webtransport_send_datagram(session, payload.as_ptr(), payload.len(), on_done, ctx) };
        let d = wait(rx);
        assert_eq!(d.status, 0, "{}", String::from_utf8_lossy(&d.data));
    };
    let receive = || {
        let (ctx, rx) = op();
        unsafe { pqc_webtransport_receive_datagram(session, on_done, ctx) };
        let d = wait(rx);
        assert_eq!(d.status, 0);
        d.data
    };
    datagram(b"ping");
    assert_eq!(receive(), b"echo:ping");

    let (ctx, rx) = op();
    unsafe { pqc_webtransport_accept_stream(session, on_done, ctx) };
    let accepted = wait(rx);
    assert_eq!(accepted.status, 0);
    assert_eq!(accepted.aux % 4, 1, "a server-initiated bidirectional stream");
    let stream = accepted.handle;
    assert_eq!(read_all(stream), b"from server");
    let (ctx, rx) = op();
    unsafe { pqc_stream_write(stream, b"reply".as_ptr(), 5, on_done, ctx) };
    assert_eq!(wait(rx).status, 0);
    let (ctx, rx) = op();
    unsafe { pqc_stream_finish(stream, std::ptr::null(), 0, on_done, ctx) };
    assert_eq!(wait(rx).status, 0);
    datagram(b"reply?");
    assert_eq!(receive(), b"got:reply");

    datagram(b"bye");
    assert_eq!(closed.recv_timeout(Duration::from_secs(5)).expect("session end").status, 0);
    let (ctx, rx) = op();
    unsafe { pqc_webtransport_open_stream(session, 1, on_done, ctx) };
    assert_eq!(wait(rx).status, ffi::PQC_E_CLOSED);

    unsafe {
        pqc_stream_free(stream);
        pqc_webtransport_free(session);
        pqc_client_free(client);
    }
    drop(rt);
}

/// A server that resets the CONNECT before responding: H3_SETTINGS_ERROR is retried on the same connection, other
/// codes on a new connection, and a server that keeps resetting fails after a bounded number of connections.
#[test]
fn webtransport_connect_retries_a_reset_before_the_response() {
    use pqctls::ffi::webtransport::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    init();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let server_config =
        pqctls::tls::quic_server_config(&server_settings(&[b"h3"], pqctls::tls::ClientAuth::None)).unwrap();
    let endpoint = rt.block_on(async { quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap() });
    let port = endpoint.local_addr().unwrap().port();
    let connections = Arc::new(AtomicUsize::new(0));
    let flaky_requests = Arc::new(AtomicUsize::new(0));
    {
        let connections = connections.clone();
        let flaky_requests = flaky_requests.clone();
        rt.spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                let conn = incoming.await.unwrap();
                connections.fetch_add(1, Ordering::SeqCst);
                let flaky_requests = flaky_requests.clone();
                tokio::spawn(async move {
                    let mut h3 = h3::server::builder()
                        .enable_webtransport(true)
                        .enable_extended_connect(true)
                        .enable_datagram(true)
                        .max_webtransport_sessions(1)
                        .build::<_, Bytes>(h3_quinn::Connection::new(conn.clone()))
                        .await
                        .unwrap();
                    while let Ok(Some(resolver)) = h3.accept().await {
                        let (request, mut connect) = resolver.resolve_request().await.unwrap();
                        let reset = match request.uri().path() {
                            // First a SETTINGS error, then a code-0 reset, then a session (on the second connection).
                            "/flaky" => match flaky_requests.fetch_add(1, Ordering::SeqCst) {
                                0 => Some(h3::error::Code::H3_SETTINGS_ERROR),
                                1 => Some(h3::error::Code::from(0)),
                                _ => None,
                            },
                            _ => Some(h3::error::Code::from(0)),
                        };
                        if let Some(code) = reset {
                            connect.stop_sending(code);
                            connect.stop_stream(code);
                            continue;
                        }
                        connect
                            .send_response(
                                http::Response::builder().status(200).header("sec-webtransport-http3-draft", "draft02").body(()).unwrap(),
                            )
                            .await
                            .unwrap();
                        conn.closed().await;
                        return;
                    }
                });
            }
        });
    }

    let client = new_client();
    let connect = |path: &str| {
        let uri = format!("https://localhost:{port}{path}");
        let (ctx, rx) = op();
        unsafe { pqc_webtransport_connect(client, uri.as_ptr(), uri.len(), std::ptr::null(), 0, on_done, ctx) };
        wait(rx)
    };

    let opened = connect("/flaky");
    assert_eq!(opened.status, 200, "{}", String::from_utf8_lossy(&opened.data));
    assert_eq!(flaky_requests.load(Ordering::SeqCst), 3);
    assert_eq!(connections.load(Ordering::SeqCst), 2, "the SETTINGS error is retried on the same connection");
    unsafe { pqc_webtransport_free(opened.handle) };

    let failed = connect("/always-reset");
    let message = String::from_utf8_lossy(&failed.data).into_owned();
    assert_eq!(failed.status, ffi::PQC_E_PROTOCOL, "{message}");
    assert!(message.contains("before responding, 3 times"), "{message}");
    assert_eq!(connections.load(Ordering::SeqCst), 2 + 3);

    unsafe { pqc_client_free(client) };
    drop(rt);
}

#[test]
fn unknown_key_exchange_is_an_argument_error() {
    init();
    let o = Options::client();
    let mut raw = o.raw();
    raw.key_exchange = 5;
    let mut client = std::ptr::null();
    assert_eq!(unsafe { pqc_client_new(&raw, &mut client) }, ffi::PQC_E_ARGUMENT as i32);
    assert!(client.is_null());
    for kx in 0..=4 {
        raw.key_exchange = kx;
        assert_eq!(unsafe { pqc_client_new(&raw, &mut client) }, 0);
        unsafe { pqc_client_free(client) };
    }
}
