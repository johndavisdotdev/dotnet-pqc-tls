# dotnet-pqc-tls

[![Build status](https://badge.buildkite.com/1b30b3a47b8bfd7f83f38ee65f38167106e736e11d01063e16.svg?branch=main)](https://buildkite.com/john-davis-dot-dev/dotnet-pqc-tls) [![Coverage](https://img.shields.io/endpoint?url=https://gist.githubusercontent.com/johndavisdotdev/630a44a4eddded3bd933e05d89649f97/raw/dotnet-pqc-tls-coverage.json)](https://buildkite.com/john-davis-dot-dev/dotnet-pqc-tls) [![NuGet PqcCrypto](https://img.shields.io/nuget/v/PqcCrypto.svg?label=PqcCrypto)](https://www.nuget.org/packages/PqcCrypto) [![NuGet PqcHttpServer](https://img.shields.io/nuget/v/PqcHttpServer.svg?label=PqcHttpServer)](https://www.nuget.org/packages/PqcHttpServer) [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A post-quantum TLS stack for .NET 11. It has three parts:

- **X.509 certificates** with post-quantum keys only: SQIsign and QR-UOV signatures, and ML-KEM key encapsulation.
- **TLS 1.3** with a post-quantum key exchange (HQC, ML-KEM-1024 or an X25519 + HQC-256 hybrid), AES-256-GCM, and
  SQIsign or QR-UOV certificate authentication. It is built on rustls, aws-lc-rs, hqc-kem and quinn.
- **HTTP/1.1, HTTP/2 and HTTP/3** over that TLS: a Kestrel transport for ASP.NET Core, and an HTTP client that also
  plugs into `System.Net.Http.HttpClient` and gRPC.

Every algorithm on the wire and in the certificates is post-quantum. A classical-only key exchange or signature is
never negotiated. The stack exists to try SQIsign, QR-UOV and HQC end to end, in real .NET applications, before TLS
has codepoints for them. The cost is that it does not interoperate with other TLS stacks (see
[Interoperability](#interoperability)).

| Package | Contents | Native libraries |
|---|---|---|
| `PqcCrypto.SQISign` | SQIsign signatures, NIST levels I, III, V | `pqcsqisign_p324_3`, `pqcsqisign_p500_27`, `pqcsqisign_p664_17` |
| `PqcCrypto.QRUOV` | QR-UOV signatures, NIST levels I, III, V | `pqcqruov_1q127L10`, `pqcqruov_3q127L10`, `pqcqruov_5q127L10` |
| `PqcCrypto` | X.509 certificates, CSRs (PKCS#10), PKCS#8, PKCS#12, RFC 5280 path validation, ML-KEM | `pqcmlkem` |
| `PqcTls.Native` | TLS 1.3, TLS-over-TCP and QUIC listeners, HTTP/1.1, HTTP/2 and HTTP/3 client | `pqctls` |
| `PqcHttpClient` | `PqcTlsHttpClient`, `PqcHttpMessageHandler` for `HttpClient` | |
| `PqcHttpServer` | Kestrel transport: `UsePqcTransport`, `UsePqcTls` | |
| `PqcCrypto.Cli` (tool) | `pqc`: a certificate authority on the command line | |
| `PqcCurl` (tool) | `pqsqi-curl`: curl for post-quantum TLS | |

The packages are listed in dependency order. Each package with native code carries libraries for `linux-x64`,
`linux-arm64`, `win-x64`, `osx-x64` and `osx-arm64`.

## Contents

- [ASP.NET Core server](#aspnet-core-server)
- [HTTP client](#http-client)
- [gRPC](#grpc)
- [Certificate authority](#certificate-authority)
- [pqsqi-curl](#pqsqi-curl)
- [Reference](#reference)

## ASP.NET Core server

```bash
dotnet add package PqcHttpServer
```

`UsePqcTransport` adds the post-quantum TCP and QUIC transports to Kestrel. `UsePqcTls` marks the endpoints they
serve. Each marked endpoint serves every protocol enabled on it, HTTP/3 included, over the same port.

```csharp
using System.Security.Cryptography.X509Certificates;

using Microsoft.AspNetCore.Server.Kestrel.Core;

using PqcCrypto;
using PqcCrypto.SQISign;
using PqcHttpServer;
using PqcTls.Native;

var builder = WebApplication.CreateBuilder(args);

builder.WebHost.UseKestrel(kestrel => kestrel.ListenLocalhost(5001, listen =>
{
    listen.Protocols = HttpProtocols.Http1AndHttp2AndHttp3;
    listen.UsePqcTls();                          // needs a fixed port: TCP and QUIC bind the same one
}));

builder.WebHost.UsePqcTransport(options =>
{
    var (certificate, issuers) = LoadOrCreateCertificate();
    options.ServerCertificate = certificate;     // SQIsign or QR-UOV, with its private key
    foreach (var issuer in issuers)
    {
        options.ServerCertificateChain.Add(issuer);
    }
    options.KeyExchange = PqcKeyExchange.Hqc256; // the default; clients must use the same KEM
});

var app = builder.Build();

app.MapGet("/hello", (HttpContext context) =>
{
    var tls = context.Features.Get<IPqcTlsConnectionFeature>();
    return $"{context.Request.Protocol} {tls?.Info.ApplicationProtocol} {tls?.KeyExchangeGroup} {tls?.CipherSuite}";
});

app.Run();

static (PqcX509Certificate Certificate, PqcX509CertificateCollection Issuers) LoadOrCreateCertificate()
{
    // Issued by the CA in "Certificate authority" below: the server certificate followed by the issuing CA.
    if (File.Exists("www-fullchain.pem"))
    {
        var chain = PqcX509CertificateCollection.LoadPemFile("www-fullchain.pem");
        var certificate = PqcX509Certificate.CreateFromPemFile("www-fullchain.pem", "www.key");
        return (certificate, new PqcX509CertificateCollection(chain.Skip(1)));
    }

    // Otherwise a throwaway development PKI: a SQIsign-V root (written to dev-root.pem for clients) and a
    // certificate for localhost.
    using var rootKeys = PqcKeyPair.GenerateSQISign(SQISignLevel.Level_V);
    var root = new PqcCertificateSigningRequest("CN=Development Root", rootKeys).AsCertificateAuthority().SelfSign();
    File.WriteAllText("dev-root.pem", root.ExportCertificatePem());

    using var keys = PqcKeyPair.GenerateSQISign(SQISignLevel.Level_V);
    var san = new SubjectAlternativeNameBuilder();
    san.AddDnsName("localhost");
    var server = new PqcCertificateSigningRequest("CN=localhost", keys)
        .AsEndEntity(serverAuth: true, clientAuth: false)
        .WithExtension(san.Build())
        .Sign(root)
        .CopyWithPrivateKey(keys.PrivateKey);
    return (server, new PqcX509CertificateCollection());
}
```

To require client certificates (mutual TLS), add this to the `UsePqcTransport` callback. The verified chain, end-entity
first, is in `IPqcTlsConnectionFeature.ClientCertificateChain`:

```csharp
options.ClientCertificateMode = PqcClientCertificateMode.RequireCertificate; // or AllowCertificate
options.ClientCertificateTrustAnchors.ImportFromPemFile("root.pem");
```

```csharp
app.MapGet("/whoami", (HttpContext context) =>
{
    var chain = context.Features.Get<IPqcTlsConnectionFeature>()?.ClientCertificateChain;
    return chain is { Count: > 0 } ? chain[0].Subject : "anonymous";
});
```

| `PqcServerOptions` | Default | Meaning |
|---|---|---|
| `ServerCertificate` | required | Server certificate with its SQIsign or QR-UOV private key |
| `ServerCertificateChain` | empty | Intermediate certificates sent after the server certificate |
| `ClientCertificateMode` | `NoCertificate` | `NoCertificate`, `AllowCertificate` or `RequireCertificate` |
| `ClientCertificateTrustAnchors` | empty | Roots for client chains. Required when client certificates are allowed or required |
| `HandshakeTimeout` | 10 s | Time allowed for a TLS handshake |
| `KeyExchange` | `Hqc256` | The one KEM the server accepts (`PqcKeyExchange`) |

`IPqcTlsConnectionFeature` also exposes `Info` (`TlsConnectionInfo`: protocol, ALPN, SNI, cipher suite, group,
endpoints and peer certificates). The transport also sets Kestrel's `ITlsConnectionFeature`, `ITlsHandshakeFeature`
and `ITlsApplicationProtocolFeature`. The platform cannot verify SQIsign or QR-UOV certificates, so use
`IPqcTlsConnectionFeature` rather than `ITlsConnectionFeature.ClientCertificate`.

## HTTP client

```bash
dotnet add package PqcHttpClient
```

`PqcTlsHttpClient` pools connections per origin, so share one instance. `PqcHttpMessageHandler` adapts it to
`HttpClient`. Trust comes only from `TrustAnchors`; there is no system store for these roots.

```csharp
using System.Net;

using PqcHttpClient;

var options = new PqcHttpClientOptions();
options.TrustAnchors.ImportFromPemFile("root.pem");

using var pqc = new PqcTlsHttpClient(options);
using var http = new HttpClient(new PqcHttpMessageHandler(pqc))
{
    DefaultRequestVersion = HttpVersion.Version30,                  // HTTP/3 over QUIC
    DefaultVersionPolicy = HttpVersionPolicy.RequestVersionOrLower, // fall back to HTTP/2 or HTTP/1.1 over TCP
};

using var response = await http.GetAsync("https://localhost:5001/hello");
Console.WriteLine($"HTTP/{response.Version}: {await response.Content.ReadAsStringAsync()}");
```

The handler streams request content while the response is read. Response trailers reach
`HttpResponseMessage.TrailingHeaders` once the body has been read to the end.

The native API reports the negotiated connection:

```csharp
await using var response = await pqc.SendAsync(new PqcHttpRequest(PqcHttpMethod.GET, new Uri("https://localhost:5001/hello"))
{
    Version = PqcHttpVersion.Http3,
    VersionPolicy = PqcHttpVersionPolicy.Exact,
});

var body = new MemoryStream();
await response.Stream.Input.CopyToAsync(body);
await response.Stream.Input.CompleteAsync();

var connection = response.Connection!;
Console.WriteLine($"{response.StatusCode} {connection.Protocol} {connection.ApplicationProtocol} {connection.KeyExchangeGroup}");
// 200 TLSv1.3 h3 HQC256
```

A client certificate for mutual TLS (`agent.pem` and `agent.key` come from the CA section below):

```csharp
options.ClientCertificate = PqcX509Certificate.CreateFromPemFile("agent.pem", "agent.key");
```

| `PqcHttpClientOptions` | Default | Meaning |
|---|---|---|
| `TrustAnchors` | empty | Roots that server chains must lead to. Required unless `DangerousAcceptAnyServerCertificate` |
| `ClientCertificate` | `null` | Client certificate with its SQIsign or QR-UOV private key |
| `ClientCertificateChain` | empty | Intermediates sent after the client certificate |
| `ConnectTimeout` | 10 s | Connect time, TLS handshake included |
| `DefaultVersion` | `Http3` | `Http11`, `Http2` or `Http3` (`PqcHttpVersion`) |
| `DefaultVersionPolicy` | `OrLower` | `Exact`, `OrLower` or `OrHigher` (`PqcHttpVersionPolicy`) |
| `DangerousAcceptAnyServerCertificate` | `false` | Skip chain, validity and host name checks. The handshake signature is still verified. Testing only |
| `KeyExchange` | `Hqc256` | The one KEM offered. It must match the server's |

`OrLower` from HTTP/3 falls back to TCP only when no QUIC connection can be made, which is detected at the connect
timeout. `OrHigher` stays on TCP: there is no Alt-Svc discovery of HTTP/3.

## gRPC

This follows `Http/PqcHttp.Tests` (`GrpcTests.cs`, `EchoService.cs`, `Protos/echo.proto`). gRPC trailers, which carry
the status, work over HTTP/2 and HTTP/3.

`Protos/echo.proto`:

```protobuf
syntax = "proto3";

option csharp_namespace = "EchoDemo";

package echodemo;

service Echo {
  rpc Unary (EchoMessage) returns (EchoMessage);
  rpc ServerStream (StreamRequest) returns (stream EchoMessage);
}

message EchoMessage {
  string text = 1;
  bytes payload = 2;
}

message StreamRequest {
  string text = 1;
  int32 count = 2;
}
```

**Server.** Reference `PqcHttpServer` and `Grpc.AspNetCore`, add `<Protobuf Include="Protos\echo.proto" GrpcServices="Server" />`,
and extend the server above:

```csharp
builder.Services.AddGrpc();
// ...
app.MapGrpcService<EchoService>();
```

```csharp
using EchoDemo;

using Grpc.Core;

using PqcHttpServer;

public sealed class EchoService : Echo.EchoBase
{
    public override Task<EchoMessage> Unary(EchoMessage request, ServerCallContext context)
    {
        var tls = context.GetHttpContext().Features.Get<IPqcTlsConnectionFeature>();
        context.ResponseTrailers.Add("x-key-exchange", tls?.KeyExchangeGroup ?? "none");
        return Task.FromResult(new EchoMessage { Text = request.Text, Payload = request.Payload });
    }

    public override async Task ServerStream(StreamRequest request, IServerStreamWriter<EchoMessage> responseStream, ServerCallContext context)
    {
        for (int i = 0; i < request.Count; i++)
        {
            await responseStream.WriteAsync(new EchoMessage { Text = $"{request.Text} {i}" });
        }
    }
}
```

**Client.** Reference `PqcHttpClient`, `Grpc.Net.Client`, `Google.Protobuf` and `Grpc.Tools`, and add
`<Protobuf Include="Protos\echo.proto" GrpcServices="Client" />`. Grpc.Net.Client sends every call as HTTP/2, so a
small handler pins HTTP/3. Without it, calls use HTTP/2.

```csharp
using System.Net;

using EchoDemo;

using Grpc.Core;
using Grpc.Net.Client;

using PqcHttpClient;

var options = new PqcHttpClientOptions();
options.TrustAnchors.ImportFromPemFile("root.pem");

using var channel = GrpcChannel.ForAddress("https://localhost:5001", new GrpcChannelOptions
{
    HttpHandler = new Http3Handler
    {
        InnerHandler = new PqcHttpMessageHandler(new PqcTlsHttpClient(options), disposeClient: true),
    },
    DisposeHttpClient = true,
});
var client = new Echo.EchoClient(channel);

using var call = client.UnaryAsync(new EchoMessage { Text = "hello" });
var reply = await call.ResponseAsync;
Console.WriteLine($"{reply.Text}, key exchange {call.GetTrailers().GetValue("x-key-exchange")}");

using var stream = client.ServerStream(new StreamRequest { Text = "item", Count = 3 });
await foreach (var message in stream.ResponseStream.ReadAllAsync())
{
    Console.WriteLine(message.Text);
}

sealed class Http3Handler : DelegatingHandler
{
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        request.Version = HttpVersion.Version30;
        request.VersionPolicy = HttpVersionPolicy.RequestVersionExact;
        return base.SendAsync(request, cancellationToken);
    }
}
```

## Certificate authority

### With the `pqc` tool

```bash
dotnet tool install --global PqcCrypto.Cli
```

This builds a SQIsign-V root, a SQIsign-III issuing CA, a QR-UOV-I server certificate for `localhost` and a
SQIsign-I client certificate. A chain may mix the two signature families. Passwords are read from environment
variables, so they stay off the command line.

```bash
export ROOT_PASSWORD='…' SUB_PASSWORD='…'

# Root CA: a new SQIsign-V key (the default), self-signed. root.pem is the trust anchor to distribute.
pqc root -s "CN=Example Root CA, O=Example" --pfx root.pfx --password env:ROOT_PASSWORD --cert root.pem

# Issuing CA: its own key and CSR, signed by the root as a CA that may issue only end-entity certificates
pqc csr -a SQIsign-III -t intermediate-ca -s "CN=Example Issuing CA, O=Example" \
    -o sub.csr --key-out sub.key --key-password env:SUB_PASSWORD
pqc issue --ca-pfx root.pfx --ca-password env:ROOT_PASSWORD --csr sub.csr --ca --path-length 0 \
    --cert sub.pem --key sub.key --key-password env:SUB_PASSWORD --pfx sub.pfx --password env:SUB_PASSWORD

# TLS server certificate for localhost. www-fullchain.pem (certificate + issuing CA) and www.key go to the server.
pqc csr -a QR-UOV-I -s "CN=localhost" --dns localhost --server-auth -o www.csr --key-out www.key
pqc issue --ca-pfx sub.pfx --ca-password env:SUB_PASSWORD --csr www.csr -t tls-server \
    --cert www.pem --fullchain www-fullchain.pem

# TLS client certificate
pqc csr -a SQIsign-I -t tls-client -s "CN=build-agent-7, O=Example" -o agent.csr --key-out agent.key
pqc issue --ca-pfx sub.pfx --ca-password env:SUB_PASSWORD --csr agent.csr -t tls-client --fullchain agent.pem

# Inspect and verify
pqc show www-fullchain.pem
pqc show root.pfx --password env:ROOT_PASSWORD
pqc verify --cert www-fullchain.pem --trust root.pem
pqc verify --cert agent.pem --trust root.pem
```

`www.key` and `agent.key` are written unencrypted here (the tool warns). Add `--key-password` to encrypt them.
`pqc` checks every certificate against RFC 5280 before it signs, and validates the result before it writes it. See
[Crypto/PqcCrypto.Cli/README.md](Crypto/PqcCrypto.Cli/README.md) for templates, profiles, ML-KEM certificates and the
full option reference, or run `pqc wizard`.

### In code

The same PKI with `PqcCrypto`:

```csharp
using System.Security.Cryptography.X509Certificates;

using PqcCrypto;
using PqcCrypto.QRUOV;
using PqcCrypto.SQISign;

var now = DateTimeOffset.UtcNow;

// Root CA: SQIsign-V, self-signed for 20 years. SelfSign keeps a copy of the private key on the result.
using var rootKeys = PqcKeyPair.GenerateSQISign(SQISignLevel.Level_V);
using var root = new PqcCertificateSigningRequest("CN=Example Root CA, O=Example", rootKeys)
    .AsCertificateAuthority()
    .SelfSign(now.AddMinutes(-5), now.AddYears(20));

// Issuing CA: SQIsign-III, path length 0. Sign returns a certificate without a key; attach it to sign with it.
using var subKeys = PqcKeyPair.GenerateSQISign(SQISignLevel.Level_III);
using var sub = new PqcCertificateSigningRequest("CN=Example Issuing CA, O=Example", subKeys)
    .AsCertificateAuthority(pathLengthConstraint: 0)
    .Sign(root, now.AddMinutes(-5), now.AddYears(10))
    .CopyWithPrivateKey(subKeys.PrivateKey);

// Server: QR-UOV-I, localhost. Sign(issuer) gives one year, capped at the issuer's expiry.
using var serverKeys = PqcKeyPair.GenerateQRUOV(QRUOVLevel.Level_I);
var san = new SubjectAlternativeNameBuilder();
san.AddDnsName("localhost");
using var server = new PqcCertificateSigningRequest("CN=localhost", serverKeys)
    .AsEndEntity(serverAuth: true, clientAuth: false)
    .WithExtension(san.Build())
    .Sign(sub)
    .CopyWithPrivateKey(serverKeys.PrivateKey);

// Client: SQIsign-I
using var clientKeys = PqcKeyPair.GenerateSQISign(SQISignLevel.Level_I);
using var client = new PqcCertificateSigningRequest("CN=build-agent-7, O=Example", clientKeys)
    .AsEndEntity(serverAuth: false, clientAuth: true)
    .Sign(sub)
    .CopyWithPrivateKey(clientKeys.PrivateKey);

// Verify (RFC 5280 path validation)
var chain = new PqcX509CertificateChain();
chain.ChainPolicy.CustomTrustStore.Add(root);
chain.ChainPolicy.ExtraStore.Add(sub);
if (!chain.Build(server))
{
    throw new InvalidOperationException(string.Join("\n", chain.ChainStatusMessages));
}

// Write the files the server, client and pqsqi-curl examples use
File.WriteAllText("root.pem", root.ExportCertificatePem());
File.WriteAllText("www-fullchain.pem", server.ExportCertificatePem() + sub.ExportCertificatePem());
File.WriteAllText("www.key", server.PrivateKey!.ExportPkcs8PrivateKeyPem());
File.WriteAllText("agent.pem", client.ExportCertificatePem() + sub.ExportCertificatePem());
File.WriteAllText("agent.key", client.PrivateKey!.ExportPkcs8PrivateKeyPem());
File.WriteAllBytes("sub.pfx", sub.ExportPkcs12("changeit", [root]));
```

Keys can be encrypted with `ExportEncryptedPkcs8PrivateKeyPem(password)` and loaded with
`PqcX509Certificate.CreateFromEncryptedPemFile(certPath, password, keyPath)`. A PFX loads
with `PqcX509Certificate.LoadPkcs12FromFile` (the certificate that has a key) or
`PqcX509CertificateCollection.LoadPkcs12FromFile` (every certificate). `PqcCertificateSigningRequest` also writes and
reads PKCS#10 (`CreateSigningRequestPem`, `LoadSigningRequestPem`), and `PqcExtensions` builds the other RFC 5280
extensions (name constraints, policies, CRL distribution points, AIA and more).

## pqsqi-curl

```bash
dotnet tool install --global PqcCurl
```

`pqsqi-curl` takes curl's options. Against the server from [ASP.NET Core server](#aspnet-core-server), with the CA
from [Certificate authority](#certificate-authority):

```bash
# HTTP/2, falling back to HTTP/1.1 (the default)
pqsqi-curl --cacert root.pem https://localhost:5001/hello

# HTTP/3 over QUIC, falling back to TCP; -v shows the TLS session and the certificate checks
pqsqi-curl --cacert root.pem --http3 -v https://localhost:5001/hello

# HTTP/3 only, printing the HTTP version and status
pqsqi-curl --cacert root.pem --http3-only -s -o /dev/null -w '%{http_version} %{http_code}\n' https://localhost:5001/hello

# A client certificate (mutual TLS); PQSQI_CA_BUNDLE replaces --cacert
export PQSQI_CA_BUNDLE=root.pem
pqsqi-curl -E agent.pem --key agent.key https://localhost:5001/whoami

# A server configured with PqcKeyExchange.MlKem1024
pqsqi-curl --curves mlkem1024 https://localhost:5001/hello
```

| Option | Meaning |
|---|---|
| `-X, --request <METHOD>` | GET, POST, PUT, DELETE, PATCH, HEAD, OPTIONS, TRACE, QUERY |
| `-H, --header <"Name: value">` | Add a header (`Name:` removes it, `Name;` sends it empty). Repeatable |
| `-d, --data`, `--data-raw`, `--data-binary`, `--data-urlencode` | Request body, as curl. Repeatable, joined with `&` |
| `-G, --get` | Put the data in the query string and use GET |
| `-i, --include` / `-I, --head` | Include response headers / headers only (HEAD) |
| `-o, --output <FILE>` / `-O, --remote-name` | Write the body to a file |
| `-L, --location`, `--max-redirs <N>` | Follow redirects (default limit 50) |
| `-f, --fail` | Exit 22 on HTTP status 400 or above |
| `-s, --silent`, `-S, --show-error`, `-v, --verbose` | Output control |
| `-u, --user <user:password>`, `-A, --user-agent <UA>` | Basic authentication, User-Agent |
| `-w, --write-out <FORMAT>` | `%{http_code}`, `%{http_version}`, `%{url_effective}`, `%{size_download}`, `%{time_total}`, `%{num_redirects}`, `%{content_type}` |
| `-m, --max-time <S>`, `--connect-timeout <S>` | Timeouts in seconds |
| `--cacert <FILE>` | PEM trust anchors. Default: `$PQSQI_CA_BUNDLE`. There is no system store |
| `-k, --insecure` | Skip chain, validity and host name checks. The handshake signature is still verified |
| `--curves <GROUP>` | Exactly one of `hqc256` (default), `hqc192`, `hqc128`, `mlkem1024`, `x25519hqc256` |
| `-E, --cert <FILE>`, `--key <FILE>`, `--pass <SECRET>` | Client certificate: PEM (key in the same file or in `--key`) or PKCS#12 (`.p12`, `.pfx`) |
| `--http1.1`, `--http2`, `--http3`, `--http3-only` | HTTP version (see [HTTP versions](#http-versions-and-alpn)) |
| `-V, --version` | Version and features |

Bundled short flags work as in curl (`-sSL`, `-XPOST`). Exit codes follow curl, for example 77 (no or unreadable trust
anchors), 58 (client certificate), 59 (`--curves`), 28 (timeout) and 22 (`--fail`).

## Reference

### TLS version

| Item | Value |
|---|---|
| Protocol | TLS 1.3 only (RFC 8446). TLS 1.2 and earlier are refused |
| 0-RTT | Disabled |
| Trust | Explicitly configured trust anchors only. No system or platform roots |
| Key exchange | Exactly one group per endpoint. A client offers it and a server accepts only it, so both ends must configure the same one |

### Cipher suites

| IANA name | Codepoint | Use |
|---|---|---|
| `TLS_AES_256_GCM_SHA384` | `0x13,0x02` | The only suite over TCP. Required over QUIC |
| `TLS_AES_128_GCM_SHA256` | `0x13,0x01` | QUIC only. QUIC v1 Initial packets (RFC 9001) need it in the suite list. The server prefers AES-256 by its own order and refuses any ClientHello that does not offer AES-256 |

The negotiated suite is reported as `TLS13_AES_256_GCM_SHA384` (rustls' name). QUIC client connections do not report
it (`TlsConnectionInfo.CipherSuite` is `null`), because quinn does not expose it.

### Key-exchange groups

All groups are KEMs. The client's key share is the encapsulation key, the server answers with the ciphertext, and the
32-byte KEM secret is the TLS 1.3 key-exchange input.

| `PqcKeyExchange` | `--curves` | Reported group | Codepoint | Algorithm | NIST level | Client share (B) | Server share (B) | Secret (B) |
|---|---|---|---|---|---|---|---|---|
| `Hqc256` (default) | `hqc256` | `HQC256` | `0xFE43` (private use) | HQC-256 (FIPS 207) | 5 | 7,237 | 14,421 | 32 |
| `Hqc192` | `hqc192` | `HQC192` | `0xFE42` (private use) | HQC-192 | 3 | 4,514 | 8,978 | 32 |
| `Hqc128` | `hqc128` | `HQC128` | `0xFE41` (private use) | HQC-128 | 1 | 2,241 | 4,433 | 32 |
| `MlKem1024` | `mlkem1024` | `MLKEM1024` | `0x0202` (IANA) | ML-KEM-1024 (FIPS 203) | 5 | 1,568 | 1,568 | 32 |
| `X25519Hqc256` | `x25519hqc256` | `X25519HQC256` | `0xFE44` (private use) | HQC-256 + X25519 hybrid | 5 (HQC-256 component) | 7,269 | 14,453 | 64 |

- HQC uses RustCrypto's `hqc-kem`, with randomness from AWS-LC. ML-KEM-1024 in TLS uses aws-lc-rs.
- The hybrid is built like X25519MLKEM768 (draft-ietf-tls-ecdhe-mlkem). Each share is the HQC-256 part followed by the
  32-byte X25519 part, and the secret is the HQC secret followed by the X25519 secret. The session stays secure while
  either component holds.
- There is no purely classical group.

### Signature algorithms

SQIsign and QR-UOV are the only signature algorithms accepted, both for certificates and for TLS 1.3
CertificateVerify, on servers and on clients (mutual TLS). Each OID names both the key algorithm and the signature
algorithm, with absent parameters (as with ML-DSA and EdDSA). Signatures are "pure": the message is hashed internally
with SHAKE256.

| Algorithm | Parameter set | OID | TLS SignatureScheme | NIST level | Public key (B) | Secret key (B) | Signature (B) |
|---|---|---|---|---|---|---|---|
| `SQIsign-I` | `p324_3` | `1.3.6.1.4.1.66221.11` | `0xFE11` (private use) | 1 | 83 | 270 | 200 |
| `SQIsign-III` | `p500_27` | `1.3.6.1.4.1.66221.12` | `0xFE12` (private use) | 3 | 129 | 417 | 306 |
| `SQIsign-V` | `p664_17` | `1.3.6.1.4.1.66221.13` | `0xFE13` (private use) | 5 | 169 | 549 | 406 |
| `QR-UOV-I` | `1q127L10` (q=127, L=10, v=540, m=60) | `1.3.6.1.4.1.66221.21` | `0xFE21` (private use) | 1 | 11,041 | 32 | 541 |
| `QR-UOV-III` | `3q127L10` (q=127, L=10, v=820, m=90) | `1.3.6.1.4.1.66221.22` | `0xFE22` (private use) | 3 | 35,454 | 32 | 821 |
| `QR-UOV-V` | `5q127L10` (q=127, L=10, v=1040, m=110) | `1.3.6.1.4.1.66221.23` | `0xFE23` (private use) | 5 | 63,541 | 32 | 1,039 |

- SQIsign is [the-sqisign](https://github.com/SQIsign/the-sqisign), vendored. Its secret key begins with the public
  key. Keys and signatures are small, and signing is slow.
- QR-UOV is the round 3 implementation, with SHAKE public-seed expansion. The secret key is a 32-byte seed. Signing and
  verification are fast, and public keys are large.
- A chain may mix the two families: a SQIsign CA can certify a QR-UOV key, and the reverse.
- Private keys are PKCS#8 with the OIDs above. The C# constants are `PqcAlgorithms.SQISignLevelI` … `QRUOVLevelV`,
  `SQISignOids` and `QRUOVOids`. Sizes are available at run time from `SQISignParameters` and `QRUOVParameters`.

### ML-KEM in certificates

`PqcCrypto` certifies ML-KEM public keys for encryption certificates. These are separate from TLS, whose key exchange
is ephemeral.

| Algorithm | OID | NIST level | Encapsulation key (B) |
|---|---|---|---|
| `ML-KEM-512` | `2.16.840.1.101.3.4.4.1` | 1 | 800 |
| `ML-KEM-768` | `2.16.840.1.101.3.4.4.2` | 3 | 1,184 |
| `ML-KEM-1024` | `2.16.840.1.101.3.4.4.3` | 5 | 1,568 |

- An ML-KEM key cannot sign, so it cannot make a CSR or self-sign. A SQIsign or QR-UOV CA certifies the bare public
  key: `new PqcCertificateSigningRequest(subjectName, keys.PublicKey)`, with keyUsage `keyEncipherment` (the only
  usage `pqc` allows for ML-KEM). With the
  tool, use `pqc keygen -a ML-KEM-768 … --public-out kem.pub` and then `pqc issue --public-key kem.pub`.
- Use: `certificate.PublicKey.CreateMLKem().Encapsulate(...)` and `privateKey.Decapsulate(ciphertext)`.
- Keys are `PqcMLKem`, an `System.Security.Cryptography.MLKem` backed by the bundled `pqcmlkem` library (RustCrypto
  `ml-kem`). They need neither OpenSSL 3.5 nor platform ML-KEM support, so they work on macOS too. Encodings (seed,
  expanded key, SubjectPublicKeyInfo, PKCS#8) follow RFC 9935.

### Interoperability

This stack talks only to itself. OpenSSL, BoringSSL, SChannel, `SslStream`, browsers and standard curl cannot connect
to it or verify its certificates:

- **Private OIDs.** SQIsign and QR-UOV have no standard OIDs. They are on the private arc `1.3.6.1.4.1.66221`
  (`.11`–`.13`, `.21`–`.23`).
- **Private TLS codepoints.** The SignatureSchemes `0xFE11`–`0xFE13` and `0xFE21`–`0xFE23`, and the HQC groups
  `0xFE41`–`0xFE44`, are in the private-use ranges. Only `ML-KEM-1024` (`0x0202`) is an IANA group, but a peer
  must still verify SQIsign or QR-UOV certificates.
- **No classical fallback.** There is no ECDHE-only group and no RSA, ECDSA or EdDSA signature.
- **No negotiation of the KEM.** Client and server must configure the same `PqcKeyExchange`. A mismatch fails the
  handshake.
- **No system trust.** Trust anchors are always explicit, for servers (client certificates) and clients.
- `X509Certificate2` can sometimes parse these certificates but cannot verify them. Use `PqcX509Certificate` and
  `PqcX509CertificateChain`.

Maturity: SQIsign and QR-UOV are not standardized. The vendored QR-UOV code is a reference implementation that its
upstream says is not hardened against side channels (signing is not constant-time). HQC uses a release-candidate
`hqc-kem` crate (`0.1.0-rc.0`). Treat the stack as experimental.

### HTTP versions and ALPN

| HTTP | Transport | ALPN | Client (`PqcHttpVersion`) | Server (`HttpProtocols`) |
|---|---|---|---|---|
| HTTP/1.1 | TLS 1.3 over TCP | `http/1.1` | `Http11` | `Http1` |
| HTTP/2 | TLS 1.3 over TCP | `h2` | `Http2` | `Http2` |
| HTTP/3 | QUIC v1 (TLS 1.3) | `h3` | `Http3` | `Http3` |

- **Server.** On TCP the transport advertises `h2` then `http/1.1`, as enabled on the endpoint. On QUIC it advertises
  `h3`. Kestrel parses HTTP; the native transport terminates TLS and QUIC.
- **Client.** ALPN follows the version and policy:

  | Version | `Exact` | `OrLower` | `OrHigher` |
  |---|---|---|---|
  | `Http11` | `http/1.1` | `http/1.1` | `h2`, `http/1.1` |
  | `Http2` | `h2` | `h2`, `http/1.1` | `h2` |
  | `Http3` | `h3` | `h3`, then `h2`, `http/1.1` over TCP if QUIC cannot connect | not supported |

- **pqsqi-curl.** `--http1.1` = HTTP/1.1 exact; `--http2` (default) = HTTP/2 or lower; `--http3` = HTTP/3 or lower;
  `--http3-only` = HTTP/3 exact.
- **WebTransport** (draft-02 over HTTP/3, as Kestrel implements it): `PqcTlsHttpClient.ConnectWebTransportAsync` opens
  a session against Kestrel's experimental WebTransport (AppContext switch
  `Microsoft.AspNetCore.Server.Kestrel.Experimental.WebTransportAndH3Datagrams`). Every client HTTP/3 connection
  advertises extended CONNECT, HTTP datagrams and WebTransport.
- Request and response trailers work over HTTP/2, HTTP/3 and chunked HTTP/1.1. `PqcHttpRequest.Duplex` keeps the
  request body open while the response streams.

### Supported platforms

| RID | Requirement |
|---|---|
| `linux-x64` | glibc 2.31 or later (for example Ubuntu 20.04+, Debian 11+, RHEL 9+) |
| `linux-arm64` | glibc 2.31 or later |
| `win-x64` | |
| `osx-x64` | macOS 12 or later |
| `osx-arm64` | macOS 12 or later |

All packages target `net11.0`. The native libraries ship in each package under `runtimes/<rid>/native/`.
`PqcTls.Native` finds the signature libraries in the application directory or the package's native directory. To use
another directory, set `PqcNative.SignatureLibraryDirectory` before the first use.

### Building from source

Prerequisites:

- .NET 11 SDK (`global.json`: 11.0.101)
- Rust 1.85 or later, with Cargo (the crates use edition 2024)
- CMake and Ninja, and a C11 compiler (GCC or Clang)
- For packaging: PowerShell 7.3+, Docker (Linux and Windows libraries), and a Mac with Xcode command-line tools for
  the macOS libraries

```bash
git clone https://github.com/johndavisdotdev/dotnet-pqc-tls.git
cd dotnet-pqc-tls
dotnet build dotnet-pqc-tls.slnx
```

The solution build compiles the native libraries for the current machine (Cargo for `pqctls` and `pqcmlkem`, CMake for
SQIsign and QR-UOV) and copies them next to each project's output.

Cross-platform NuGet packages:

```powershell
# Every RID: linux-x64, linux-arm64 and win-x64 in Docker; osx-x64 and osx-arm64 on this Mac
./build-packages.ps1 -Version 0.1.0

# On a non-Mac machine, without the macOS libraries
./build-packages.ps1 -Version 0.1.0 -RuntimeIdentifiers linux-x64,linux-arm64,win-x64

# Pack from libraries already built, then push in dependency order
$env:NUGET_API_KEY = '...'; ./build-packages.ps1 -Version 0.1.0 -SkipNative -Publish
```

Native libraries go to `artifacts/package-native/<rid>/` and packages to `artifacts/packages/`.

Tests (TUnit for .NET, cargo-nextest for Rust) with JUnit results and Cobertura coverage in `artifacts/test-results/`,
as CI runs them (Linux CI runs this in the `eng/ci/Dockerfile` image):

```bash
eng/ci/test.sh
```

### Continuous integration

[Buildkite](https://buildkite.com/john-davis-dot-dev/dotnet-pqc-tls) on hosted agents (`.buildkite/ci.yml`). Every
build compiles the native libraries (Docker for Linux and Windows, a Mac for macOS), runs the tests on Linux x64, Linux
arm64 and macOS, packs every package, and smoke-tests the packages and tools on Ubuntu 26.04, Azure Linux 3.0 and Azure Linux
4.0 (x64 and arm64), macOS and Windows (`eng/ci/smoke.ps1`). Test results go to Buildkite Test Engine, and coverage to a merged
report and the badge above. A `v*` tag (for example `v0.1.0`) builds the same way and then publishes that version to
nuget.org.

### License

MIT; see [LICENSE](LICENSE). The native libraries include third-party code under its own licenses. The main
components are:

| Component | Where | License |
|---|---|---|
| the-sqisign | `native/the-sqisign` (vendored) | Apache-2.0 |
| QR-UOV round 3 | `native/qruov` (vendored) | 0BSD, with NIST-provided files |
| h3, h3-quinn | `native/tls_shim/vendor` (vendored, patched) | MIT |
| rustls, aws-lc-rs, quinn, hyper, hqc-kem, ml-kem and other crates | Cargo dependencies | see notices |

Each package with native code ships `THIRD-PARTY-NOTICES.txt` at its root with the full license texts. Its NuGet
license expression is MIT AND the SPDX identifiers of that code.
