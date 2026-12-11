using System.Globalization;
using System.Net;
using System.Security.Cryptography.X509Certificates;

using PqcCrypto;

using PqcHttpClient;

using PqcTls.Native;

namespace PqcCurl;

/// <summary>
/// curl's -v account of a connection: where it went, what TLS negotiated, the server certificate and how it was
/// verified, and the HTTP version, in curl's wording (as built with OpenSSL).
/// </summary>
internal sealed class TlsReport(Log log, Settings settings)
{
    private readonly HashSet<long> seen = [];

    /// <summary>Reports a connection the first time it is used; later uses are reported as curl reports reuse.</summary>
    public void Connection(TlsConnectionInfo connection, Uri url, PqcHttpVersion version)
    {
        var host = url.IdnHost;
        if (connection.ConnectionId is { } id && !seen.Add(id))
        {
            log.Info($"Re-using existing connection with host {host}");
            log.Info($"using {(version == PqcHttpVersion.Http11 ? "HTTP/1.x" : Describe(version))}");
            return;
        }

        if (connection.RemoteEndPoint is { } remote)
        {
            log.Info($"Connected to {host} ({remote.Address}) port {remote.Port}");
        }
        bool quic = connection.ApplicationProtocol == "h3";
        log.Info($"ALPN: pqsqi-curl offers {(quic ? "h3" : settings.Version == PqcHttpVersion.Http11 ? "http/1.1" : "h2,http/1.1")}");
        if (settings.CaFile is { } caFile)
        {
            log.Info($" CAfile: {caFile}");
            log.Info(" CApath: none");
        }

        var chain = connection.PeerCertificates.Select(der => PqcX509Certificate.LoadCertificate(der)).ToList();
        var leaf = chain.FirstOrDefault();
        // QUIC (quinn) does not report the suite the server chose; say so rather than guess.
        // rustls names TLS 1.3 suites "TLS13_..."; OpenSSL, and so curl, uses the IANA names ("TLS_AES_256_GCM_SHA384").
        var suite = connection.CipherSuite?.Replace("TLS13_", "TLS_", StringComparison.Ordinal)
            ?? (quic ? "(cipher suite not reported by QUIC)" : "(unknown cipher suite)");
        log.Info($"SSL connection using {connection.Protocol} / {suite} / {connection.KeyExchangeGroup ?? "(unknown group)"} / {leaf?.PublicKey.AlgorithmName ?? "(no certificate)"}");
        if (connection.ApplicationProtocol is { } alpn)
        {
            log.Info($"ALPN: server accepted {alpn}");
        }
        else
        {
            log.Info("ALPN: server did not agree on a protocol. Uses default.");
        }

        if (leaf is not null)
        {
            log.Info("Server certificate:");
            log.Info($" subject: {Name(leaf.SubjectName)}");
            log.Info($" start date: {Date(leaf.NotBefore)}");
            log.Info($" expire date: {Date(leaf.NotAfter)}");
            log.Info(" " + HostMatch(leaf, host));
            log.Info($" issuer: {Name(leaf.IssuerName)}");
            log.Info(" " + VerifyResult(chain));
            for (int level = 0; level < chain.Count; level++)
            {
                log.Info($"  Certificate level {level}: {KeyDescription(chain[level])}, signed using {chain[level].SignatureAlgorithm.FriendlyName ?? chain[level].SignatureAlgorithm.Value}");
            }
        }
        log.Info($"using {(version == PqcHttpVersion.Http11 ? "HTTP/1.x" : Describe(version))}");
    }

    public static string Describe(PqcHttpVersion version) => version switch
    {
        PqcHttpVersion.Http3 => "HTTP/3",
        PqcHttpVersion.Http2 => "HTTP/2",
        _ => "HTTP/1.1",
    };

    /// <summary>OpenSSL's one-line form, as curl prints it: RDNs in encoded order, "; " between them.</summary>
    private static string Name(X500DistinguishedName name)
    {
        var parts = new List<string>();
        foreach (var rdn in name.EnumerateRelativeDistinguishedNames(reversed: false))
        {
            if (rdn.HasMultipleElements)
            {
                parts.Add(rdn.RawData.Length == 0 ? "" : new X500DistinguishedName(Wrap(rdn.RawData.Span)).Name);
                continue;
            }
            var type = rdn.GetSingleElementType();
            var label = type.Value switch
            {
                "2.5.4.3" => "CN",
                "2.5.4.6" => "C",
                "2.5.4.7" => "L",
                "2.5.4.8" => "ST",
                "2.5.4.10" => "O",
                "2.5.4.11" => "OU",
                "2.5.4.5" => "serialNumber",
                "1.2.840.113549.1.9.1" => "emailAddress",
                "0.9.2342.19200300.100.1.25" => "DC",
                _ => type.FriendlyName ?? type.Value,
            };
            parts.Add($"{label}={rdn.GetSingleElementValue()}");
        }
        return string.Join("; ", parts);
    }

    /// <summary>A Name SEQUENCE around one encoded RDN SET, to format a multi-valued RDN.</summary>
    private static byte[] Wrap(ReadOnlySpan<byte> rdn)
    {
        var writer = new System.Formats.Asn1.AsnWriter(System.Formats.Asn1.AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteEncodedValue(rdn);
        }
        return writer.Encode();
    }

    /// <summary>OpenSSL's ASN1_TIME_print: "Dec  7 00:00:00 2026 GMT".</summary>
    private static string Date(DateTimeOffset date)
    {
        var utc = date.UtcDateTime;
        return string.Create(CultureInfo.InvariantCulture, $"{utc:MMM} {utc.Day,2} {utc:HH:mm:ss yyyy} GMT");
    }

    /// <summary>curl's subjectAltName line: the first SAN entry that matches the host, or the mismatch.</summary>
    private static string HostMatch(PqcX509Certificate leaf, string host)
    {
        var san = leaf.GetExtension<X509SubjectAlternativeNameExtension>();
        if (san is null)
        {
            // Without a SAN, curl (OpenSSL) compares the subject CN.
            var cn = leaf.SubjectName.EnumerateRelativeDistinguishedNames()
                .LastOrDefault(r => !r.HasMultipleElements && r.GetSingleElementType().Value == "2.5.4.3")?.GetSingleElementValue();
            return cn is not null && DnsMatches(cn, host)
                ? $"common name: {cn} (matched)"
                : $"subjectAltName does not match hostname {host}";
        }
        if (IPAddress.TryParse(host, out var address))
        {
            return san.EnumerateIPAddresses().Any(a => a.Equals(address))
                ? $"subjectAltName: host \"{host}\" matched cert's IP address!"
                : $"subjectAltName does not match ipv{(address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? 6 : 4)} address {host}";
        }
        foreach (var name in san.EnumerateDnsNames())
        {
            if (DnsMatches(name, host))
            {
                return $"subjectAltName: host \"{host}\" matched cert's \"{name}\"";
            }
        }
        return $"subjectAltName does not match hostname {host}";
    }

    private static bool DnsMatches(string pattern, string host)
    {
        if (string.Equals(pattern, host, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }
        // A wildcard covers exactly one leftmost label: "*.example.com" matches "a.example.com", not "a.b.example.com".
        if (pattern.StartsWith("*.", StringComparison.Ordinal) && host.IndexOf('.') is var dot and > 0)
        {
            return string.Equals(pattern[1..], host[dot..], StringComparison.OrdinalIgnoreCase);
        }
        return false;
    }

    /// <summary>
    /// "SSL certificate verify ok." when the chain was verified; with --insecure the chain is checked here against
    /// the --cacert anchors (if any) and the outcome reported in OpenSSL's terms, as curl does, without failing.
    /// </summary>
    private string VerifyResult(List<PqcX509Certificate> presented)
    {
        if (!settings.Insecure)
        {
            return "SSL certificate verify ok.";   // the TLS stack verified it, or the connection would have failed
        }
        var chain = new PqcX509CertificateChain();
        foreach (var anchor in settings.TrustAnchors)
        {
            chain.ChainPolicy.CustomTrustStore.Add(anchor);
        }
        foreach (var intermediate in presented.Skip(1))
        {
            chain.ChainPolicy.ExtraStore.Add(intermediate);
        }
        if (chain.Build(presented[0]))
        {
            return "SSL certificate verify ok.";
        }
        var status = chain.ChainStatus;
        var leaf = presented[0];
        var (reason, code) = status switch
        {
            _ when status.HasFlag(X509ChainStatusFlags.NotSignatureValid) => ("certificate signature failure", 7),
            _ when status.HasFlag(X509ChainStatusFlags.NotTimeValid) && leaf.NotBefore > DateTimeOffset.UtcNow => ("certificate is not yet valid", 9),
            _ when status.HasFlag(X509ChainStatusFlags.NotTimeValid) => ("certificate has expired", 10),
            _ when status.HasFlag(X509ChainStatusFlags.UntrustedRoot) && chain.ChainElements.Count == 1 => ("self-signed certificate", 18),
            _ when status.HasFlag(X509ChainStatusFlags.UntrustedRoot) => ("self-signed certificate in certificate chain", 19),
            _ when status.HasFlag(X509ChainStatusFlags.PartialChain) => ("unable to get local issuer certificate", 20),
            _ when status.HasFlag(X509ChainStatusFlags.InvalidBasicConstraints) => ("invalid CA certificate", 24),
            _ when status.HasFlag(X509ChainStatusFlags.HasNotPermittedNameConstraint) || status.HasFlag(X509ChainStatusFlags.HasExcludedNameConstraint)
                => ("permitted subtree violation", 47),
            _ => ("unspecified certificate verification error", 1),
        };
        return $"SSL certificate verify result: {reason} ({code}), continuing anyway.";
    }

    /// <summary>OpenSSL's "Public key type X (bits/secbits Bits/secBits)".</summary>
    private static string KeyDescription(PqcX509Certificate certificate)
    {
        var key = certificate.PublicKey;
        int bits = key.EncodedKeyValue.Length * 8;
        int? securityBits = key.SignatureSecurityLevel switch
        {
            1 => 128,
            3 => 192,
            5 => 256,
            _ => key.MLKemAlgorithm is { } kem ? kem == System.Security.Cryptography.MLKemAlgorithm.MLKem512 ? 128
                : kem == System.Security.Cryptography.MLKemAlgorithm.MLKem768 ? 192 : 256
                : null,
        };
        return $"Public key type {key.AlgorithmName} ({bits}/{(securityBits?.ToString(CultureInfo.InvariantCulture) ?? "?")} Bits/secBits)";
    }
}
