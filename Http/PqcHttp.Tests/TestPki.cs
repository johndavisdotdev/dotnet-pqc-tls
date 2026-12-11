using System.Net;
using System.Security.Cryptography.X509Certificates;

using PqcCrypto;
using PqcCrypto.QRUOV;
using PqcCrypto.SQISign;

using TUnit.Core.Interfaces;

namespace PqcHttp.Tests;

/// <summary>
/// A throwaway SQIsign PKI at NIST level V: a root CA, a server certificate for localhost (DNS only, so
/// https://127.0.0.1 does not match), a client certificate, and an unrelated root. Alongside it, a QR-UOV PKI: a
/// QR-UOV-V root with a QR-UOV-III localhost server certificate, and a QR-UOV-I client certificate issued by the
/// SQIsign root (a mixed chain).
/// </summary>
public sealed class TestPki : IAsyncInitializer, IDisposable
{
    private static readonly DateTimeOffset Now = DateTimeOffset.UtcNow;

    public PqcX509Certificate Root { get; private set; } = null!;
    public PqcX509Certificate Server { get; private set; } = null!;
    public PqcX509Certificate Client { get; private set; } = null!;
    public PqcX509Certificate UntrustedRoot { get; private set; } = null!;
    public PqcX509Certificate QRUOVRoot { get; private set; } = null!;
    public PqcX509Certificate QRUOVServer { get; private set; } = null!;
    public PqcX509Certificate QRUOVClient { get; private set; } = null!;

    public Task InitializeAsync()
    {
        Root = CreateRoot("CN=PqcHttp Test Root, O=PqcHttp Tests");
        UntrustedRoot = CreateRoot("CN=Untrusted Root, O=PqcHttp Tests");

        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("localhost");
        Server = Issue("CN=localhost", san.Build(), serverAuth: true, clientAuth: false);
        Client = Issue("CN=pqchttp-test-client", null, serverAuth: false, clientAuth: true);

        QRUOVRoot = CreateRoot("CN=PqcHttp QR-UOV Test Root, O=PqcHttp Tests", PqcKeyPair.GenerateQRUOV(QRUOVLevel.Level_V));
        var qruovSan = new SubjectAlternativeNameBuilder();
        qruovSan.AddDnsName("localhost");
        QRUOVServer = Issue("CN=localhost", qruovSan.Build(), serverAuth: true, clientAuth: false, QRUOVRoot, PqcKeyPair.GenerateQRUOV(QRUOVLevel.Level_III));
        QRUOVClient = Issue("CN=pqchttp-qruov-client", null, serverAuth: false, clientAuth: true, Root, PqcKeyPair.GenerateQRUOV(QRUOVLevel.Level_I));
        return Task.CompletedTask;
    }

    private static PqcX509Certificate CreateRoot(string name, PqcKeyPair? keys = null)
    {
        keys ??= PqcKeyPair.GenerateSQISign(SQISignLevel.Level_V);
        return new PqcCertificateSigningRequest(name, keys).AsCertificateAuthority().SelfSign(Now.AddMinutes(-5), Now.AddDays(1));
    }

    private PqcX509Certificate Issue(string name, X509Extension? extension, bool serverAuth, bool clientAuth,
        PqcX509Certificate? issuer = null, PqcKeyPair? keys = null)
    {
        keys ??= PqcKeyPair.GenerateSQISign(SQISignLevel.Level_V);
        var request = new PqcCertificateSigningRequest(name, keys).AsEndEntity(serverAuth, clientAuth);
        if (extension is not null)
        {
            request.WithExtension(extension);
        }
        return request.Sign(issuer ?? Root, Now.AddMinutes(-1), Now.AddHours(12)).CopyWithPrivateKey(keys.PrivateKey);
    }

    public void Dispose()
    {
        Root?.Dispose();
        Server?.Dispose();
        Client?.Dispose();
        UntrustedRoot?.Dispose();
        QRUOVRoot?.Dispose();
        QRUOVServer?.Dispose();
        QRUOVClient?.Dispose();
    }
}

internal static class Ports
{
    /// <summary>A port free on both TCP and UDP loopback (Kestrel cannot use port 0 for TCP and QUIC together).</summary>
    public static int GetFreePort()
    {
        for (int attempt = 0; attempt < 50; attempt++)
        {
            using var tcp = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
            tcp.Start();
            int port = ((IPEndPoint)tcp.LocalEndpoint).Port;
            tcp.Stop();
            try
            {
                using var udp4 = new System.Net.Sockets.UdpClient(new IPEndPoint(IPAddress.Loopback, port));
                using var udp6 = new System.Net.Sockets.UdpClient(new IPEndPoint(IPAddress.IPv6Loopback, port));
                using var tcp6 = new System.Net.Sockets.TcpListener(IPAddress.IPv6Loopback, port);
                tcp6.Start();
                tcp6.Stop();
                return port;
            }
            catch (System.Net.Sockets.SocketException)
            {
            }
        }
        throw new InvalidOperationException("No free port.");
    }
}
