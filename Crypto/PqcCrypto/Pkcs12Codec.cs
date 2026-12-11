using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;

namespace PqcCrypto;

/// <summary>
/// PKCS#12 (PFX) reading and writing with <see cref="Pkcs12Builder"/>/<see cref="Pkcs12Info"/>, using raw cert and
/// key bags, so no step depends on the platform understanding the post-quantum algorithms.
/// </summary>
internal static class Pkcs12Codec
{
    /// <summary>Certificate and key encryption, and MAC: PBES2 AES-256-CBC with PBKDF2-HMAC-SHA384; HMAC-SHA384.</summary>
    public static PbeParameters DefaultPbeParameters { get; } =
        new(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA384, 210_000);

    private const int MacIterations = 210_000;

    public static byte[] Export(IReadOnlyList<PqcX509Certificate> certificates, string password, PbeParameters? pbeParameters)
    {
        ArgumentNullException.ThrowIfNull(password);
        var pbe = pbeParameters ?? DefaultPbeParameters;
        var builder = new Pkcs12Builder();
        var certContents = new Pkcs12SafeContents();
        var keyContents = new Pkcs12SafeContents();
        var seen = new HashSet<string>(StringComparer.Ordinal);

        foreach (var certificate in certificates)
        {
            if (!seen.Add(certificate.Thumbprint))
            {
                continue; // the same certificate twice (e.g. a chain that repeats the leaf)
            }

            // CertBag certValue for x509Certificate is an OCTET STRING wrapping the DER certificate.
            var octets = new AsnWriter(AsnEncodingRules.DER);
            octets.WriteOctetString(certificate.RawDataSpan);
            var certBag = new Pkcs12CertBag(new Oid(PqcAlgorithms.Pkcs12X509CertType), octets.Encode());
            certContents.AddSafeBag(certBag);

            if (certificate.PrivateKey is { } key)
            {
                // localKeyId links the key to its certificate (PKCS#9 / RFC 7292 convention).
                byte[] localKeyId = certificate.GetCertHash(HashAlgorithmName.SHA256);
                certBag.Attributes.Add(new Pkcs9LocalKeyId(localKeyId));
                var keyBag = new Pkcs12ShroudedKeyBag(key.ExportEncryptedPkcs8PrivateKey(password, pbe));
                keyBag.Attributes.Add(new Pkcs9LocalKeyId(localKeyId));
                keyContents.AddSafeBag(keyBag);
            }
        }

        builder.AddSafeContentsEncrypted(certContents, password, pbe);
        if (keyContents.GetBags().Any())
        {
            // The key bag is itself encrypted, so its SafeContents need no second layer.
            builder.AddSafeContentsUnencrypted(keyContents);
        }

        builder.SealWithMac(password, pbe.HashAlgorithm, MacIterations);
        return builder.Encode();
    }

    public static List<PqcX509Certificate> Import(ReadOnlySpan<byte> data, string? password)
    {
        password ??= string.Empty;
        var info = Pkcs12Info.Decode(data.ToArray(), out int read, skipCopy: true);
        if (read != data.Length)
        {
            throw new CryptographicException("Trailing data after the PFX.");
        }

        if (info.IntegrityMode == Pkcs12IntegrityMode.Password && !info.VerifyMac(password))
        {
            throw new CryptographicException("The PFX password is incorrect, or the file has been altered.");
        }

        if (info.IntegrityMode == Pkcs12IntegrityMode.PublicKey)
        {
            throw new NotSupportedException("PFX files with public-key integrity are not supported.");
        }

        var certificates = new List<(PqcX509Certificate Certificate, byte[]? LocalKeyId)>();
        var keys = new List<(PqcPrivateKey Key, byte[]? LocalKeyId)>();
        try
        {
            foreach (var contents in info.AuthenticatedSafe)
            {
                if (contents.ConfidentialityMode == Pkcs12ConfidentialityMode.Password)
                {
                    contents.Decrypt(password);
                }
                else if (contents.ConfidentialityMode != Pkcs12ConfidentialityMode.None)
                {
                    throw new NotSupportedException($"PFX SafeContents protected with {contents.ConfidentialityMode} are not supported.");
                }

                foreach (var bag in contents.GetBags())
                {
                    byte[]? localKeyId = bag.Attributes.OfType<Pkcs9LocalKeyId>().FirstOrDefault()?.KeyId.ToArray();
                    switch (bag)
                    {
                        case Pkcs12CertBag certBag when certBag.IsX509Certificate:
                            byte[] der = AsnDecoder.ReadOctetString(certBag.EncodedCertificate.Span, AsnEncodingRules.BER, out _);
                            certificates.Add((PqcX509Certificate.FromDer(der), localKeyId));
                            break;
                        case Pkcs12ShroudedKeyBag shrouded:
                            keys.Add((PqcPrivateKey.ImportEncryptedPkcs8PrivateKey(password, shrouded.EncryptedPkcs8PrivateKey.Span), localKeyId));
                            break;
                        case Pkcs12KeyBag plain:
                            keys.Add((PqcPrivateKey.ImportPkcs8PrivateKey(plain.Pkcs8PrivateKey.Span), localKeyId));
                            break;
                    }
                }
            }

            // Attach each key to the certificate with the same public key (the localKeyId is advisory only).
            var result = new List<PqcX509Certificate>(certificates.Count);
            foreach (var (certificate, _) in certificates)
            {
                int index = keys.FindIndex(k => k.Key.PublicKey.Equals(certificate.PublicKey));
                if (index >= 0)
                {
                    result.Add(certificate.WithOwnedPrivateKey(keys[index].Key));
                    keys.RemoveAt(index);
                }
                else
                {
                    result.Add(certificate);
                }
            }

            if (keys.Count > 0)
            {
                throw new CryptographicException("The PFX contains a private key that matches none of its certificates.");
            }

            return result;
        }
        catch
        {
            foreach (var (key, _) in keys)
            {
                key.Dispose();
            }

            throw;
        }
    }
}
