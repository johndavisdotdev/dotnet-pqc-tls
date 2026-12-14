using System.IO.Pipelines;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using PqcCrypto;
using PqcCrypto.QRUOV;
using PqcCrypto.SQISign;
using PqcHttpClient;
using PqcHttpServer;
using PqcTls.Native;

// Smoke test of the published packages (eng/ci/smoke.sh): every native library, through the public API.

Console.WriteLine($"RID {RuntimeInformation.RuntimeIdentifier}, signature libraries from {PqcNative.SignatureLibraryDirectory}");

// pqcmlkem
using (var kem = PqcKeyPair.GenerateMLKem(MLKemAlgorithm.MLKem768)) Console.WriteLine("ML-KEM-768 key pair: ok");

// pqcsqisign_* and pqcqruov_* through P/Invoke (C#)
var now = DateTimeOffset.UtcNow;
var rootKeys = PqcKeyPair.GenerateSQISign(SQISignLevel.Level_I);
var root = new PqcCertificateSigningRequest("CN=Smoke Root", rootKeys).AsCertificateAuthority().SelfSign(now.AddMinutes(-5), now.AddDays(1));
var serverKeys = PqcKeyPair.GenerateQRUOV(QRUOVLevel.Level_I);
var san = new SubjectAlternativeNameBuilder(); san.AddDnsName("localhost");
var server = new PqcCertificateSigningRequest("CN=localhost", serverKeys).AsEndEntity(true, false).WithExtension(san.Build())
    .Sign(root, now.AddMinutes(-1), now.AddHours(1)).CopyWithPrivateKey(serverKeys.PrivateKey);
Console.WriteLine("SQIsign root + QR-UOV server certificate: ok");

// pqctls, which loads the signature libraries itself (QR-UOV to sign the handshake, SQIsign to verify the chain)
int port;
using (var tcp = new TcpListener(IPAddress.Loopback, 0)) { tcp.Start(); port = ((IPEndPoint)tcp.LocalEndpoint).Port; }
var builder = WebApplication.CreateSlimBuilder();
builder.Logging.ClearProviders();
builder.WebHost.UseKestrel(k => k.ListenLocalhost(port, l => { l.Protocols = HttpProtocols.Http1AndHttp2AndHttp3; l.UsePqcTls(); }));
builder.WebHost.UsePqcTransport(o => o.ServerCertificate = server);
var app = builder.Build();
app.MapGet("/hello", (HttpContext c) => $"hello over {c.Request.Protocol}");
await app.StartAsync();

var options = new PqcHttpClientOptions { ConnectTimeout = TimeSpan.FromSeconds(10) };
options.TrustAnchors.Add(root);
using var client = new PqcTlsHttpClient(options);
foreach (var version in new[] { PqcHttpVersion.Http2, PqcHttpVersion.Http3 })
{
    await using var response = await client.SendAsync(new PqcHttpRequest(PqcHttpMethod.GET, new Uri($"https://localhost:{port}/hello"))
        { Version = version, VersionPolicy = PqcHttpVersionPolicy.Exact });
    var body = new MemoryStream();
    await response.Stream.Input.CopyToAsync(body);
    await response.Stream.Input.CompleteAsync();
    Console.WriteLine($"{version}: {response.StatusCode} {Encoding.UTF8.GetString(body.ToArray())}");
    if (response.StatusCode != 200) return 1;
}
// The pqsqi-curl tool, when installed: HTTP/3 to the same server, trusting the root from a PEM file.
if (Environment.GetEnvironmentVariable("PQSQI_CURL") is { Length: > 0 } curl)
{
    var rootPem = Path.Combine(Path.GetTempPath(), $"smoke-root-{Environment.ProcessId}.pem");
    File.WriteAllText(rootPem, root.ExportCertificatePem());
    var psi = new System.Diagnostics.ProcessStartInfo(curl) { RedirectStandardOutput = true };
    foreach (var arg in new[] { "-sS", "--http3-only", "--cacert", rootPem, $"https://localhost:{port}/hello" }) psi.ArgumentList.Add(arg);
    using var process = System.Diagnostics.Process.Start(psi)!;
    var output = await process.StandardOutput.ReadToEndAsync();
    await process.WaitForExitAsync();
    Console.WriteLine($"pqsqi-curl --http3-only: exit {process.ExitCode}, {output}");
    if (process.ExitCode != 0 || !output.Contains("HTTP/3")) return 1;
}

await app.StopAsync();
Console.WriteLine("SMOKE OK");
return 0;
