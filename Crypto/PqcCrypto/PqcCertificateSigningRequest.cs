using System.Collections.ObjectModel;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using PqcCrypto.SQISign;

namespace PqcCrypto;

/// <summary>
/// A certificate request for a post-quantum key, the counterpart of <see cref="CertificateRequest"/>. Build one with a
/// key pair and add <see cref="CertificateExtensions"/>; then <see cref="SelfSign()"/> it,
/// <see cref="Sign(PqcX509Certificate)"/> it with a CA certificate, or export a PKCS#10 CSR with
/// <see cref="CreateSigningRequest"/>. A CSR received from elsewhere is read with <see cref="LoadSigningRequest(ReadOnlySpan{byte}, CertificateRequestLoadOptions)"/>.
/// </summary>
/// <remarks>
/// If the extensions do not include a subject key identifier, one is added (RFC 7093 method 2, from SHA-384). When
/// signing with a CA that has a subject key identifier, a matching authority key identifier is added too.
/// </remarks>
public sealed class PqcCertificateSigningRequest
{
    private static readonly TimeSpan BackdateAllowance = TimeSpan.FromMinutes(5);

    /// <summary>Creates a request for a key pair this process holds (required for self-signing and for <see cref="CreateSigningRequest"/>).</summary>
    public PqcCertificateSigningRequest(X500DistinguishedName subjectName, PqcKeyPair keyPair)
        : this(subjectName, keyPair.PublicKey)
    {
        PrivateKey = keyPair.PrivateKey;
    }

    /// <summary>Creates a request from a distinguished name string such as "CN=example, O=Org".</summary>
    public PqcCertificateSigningRequest(string subjectName, PqcKeyPair keyPair)
        : this(new X500DistinguishedName(subjectName), keyPair)
    {
    }

    /// <summary>Creates a request for a public key only (it can be signed by a CA, but not self-signed).</summary>
    public PqcCertificateSigningRequest(X500DistinguishedName subjectName, PqcPublicKey publicKey)
    {
        SubjectName = subjectName ?? throw new ArgumentNullException(nameof(subjectName));
        PublicKey = publicKey ?? throw new ArgumentNullException(nameof(publicKey));
    }

    public X500DistinguishedName SubjectName { get; }

    public PqcPublicKey PublicKey { get; }

    /// <summary>The subject's private key, if this process holds it. Not owned: the request never disposes it.</summary>
    public PqcPrivateKey? PrivateKey { get; }

    /// <summary>
    /// How to derive the subject key identifier added when <see cref="CertificateExtensions"/> has none, or
    /// <see langword="null"/> to add none (RFC 5280 4.2.1.2 requires one in CA certificates).
    /// </summary>
    public PqcKeyIdentifierMethod? SubjectKeyIdentifierMethod { get; set; } = PqcKeyIdentifierMethod.Sha384Truncated;

    /// <summary>
    /// What to put in the authority key identifier added at signing time when <see cref="CertificateExtensions"/> has
    /// none. <see cref="PqcAuthorityKeyIdentifierParts.KeyIdentifier"/> is used only if the issuer has a subject key
    /// identifier.
    /// </summary>
    public PqcAuthorityKeyIdentifierParts AuthorityKeyIdentifierParts { get; set; } = PqcAuthorityKeyIdentifierParts.KeyIdentifier;

    /// <summary>
    /// The issuerUniqueID field (RFC 5280 4.1.2.8), as the BIT STRING bytes. RFC 5280 says conforming CAs MUST NOT
    /// generate certificates with unique identifiers; this exists for interoperability with systems that still use them.
    /// </summary>
    public byte[]? IssuerUniqueId { get; set; }

    /// <summary>The subjectUniqueID field (RFC 5280 4.1.2.8). See <see cref="IssuerUniqueId"/>.</summary>
    public byte[]? SubjectUniqueId { get; set; }

    /// <summary>Extensions to place in the certificate (and in the CSR's extensionRequest attribute).</summary>
    public Collection<X509Extension> CertificateExtensions { get; } = [];

    /// <summary>Adds an extension and returns this request (fluent).</summary>
    public PqcCertificateSigningRequest WithExtension(X509Extension extension)
    {
        ArgumentNullException.ThrowIfNull(extension);
        CertificateExtensions.Add(extension);
        return this;
    }

    /// <summary>Adds the extensions of a CA certificate: critical basicConstraints CA:true and keyCertSign|cRLSign.</summary>
    public PqcCertificateSigningRequest AsCertificateAuthority(int? pathLengthConstraint = null)
    {
        Replace(new X509BasicConstraintsExtension(true, pathLengthConstraint.HasValue, pathLengthConstraint ?? 0, critical: true));
        Replace(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, critical: true));
        return this;
    }

    /// <summary>
    /// Adds the extensions of an end-entity TLS certificate: basicConstraints CA:false, digitalSignature, and the
    /// requested extended key usages.
    /// </summary>
    public PqcCertificateSigningRequest AsEndEntity(bool serverAuth = true, bool clientAuth = true)
    {
        Replace(new X509BasicConstraintsExtension(false, false, 0, critical: true));
        Replace(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, critical: true));
        var usages = new OidCollection();
        if (serverAuth)
        {
            usages.Add(new Oid("1.3.6.1.5.5.7.3.1", "Server Authentication"));
        }

        if (clientAuth)
        {
            usages.Add(new Oid("1.3.6.1.5.5.7.3.2", "Client Authentication"));
        }

        if (usages.Count > 0)
        {
            Replace(new X509EnhancedKeyUsageExtension(usages, critical: false));
        }

        return this;
    }

    // ---------------------------------------------------------------- signing

    /// <summary>Self-signs a certificate valid from five minutes ago for one year. See <see cref="SelfSign(DateTimeOffset, DateTimeOffset, byte[])"/>.</summary>
    public PqcX509Certificate SelfSign()
    {
        var now = DateTimeOffset.UtcNow;
        return SelfSign(now - BackdateAllowance, now.AddYears(1));
    }

    /// <summary>
    /// Creates a self-signed certificate, as <see cref="CertificateRequest.CreateSelfSigned"/>. The result carries a
    /// copy of the private key, so it can sign other certificates directly.
    /// </summary>
    public PqcX509Certificate SelfSign(DateTimeOffset notBefore, DateTimeOffset notAfter, byte[]? serialNumber = null)
    {
        var privateKey = PrivateKey ?? throw new InvalidOperationException("Self-signing requires the private key.");
        if (!privateKey.CanSign)
        {
            throw new InvalidOperationException($"A {privateKey.AlgorithmName} key cannot sign, so it cannot self-sign a certificate.");
        }

        byte[] serial = SerialOrRandom(serialNumber);
        var extensions = WithKeyIdentifiers(issuer: null, serial);
        byte[] der = Encode(SubjectName, privateKey, notBefore, notAfter, serial, extensions);
        return PqcX509Certificate.FromDer(der).CopyWithPrivateKey(privateKey);
    }

    /// <summary>
    /// Issues a certificate signed by <paramref name="issuer"/>, valid from five minutes ago for one year, capped at
    /// the issuer's own expiry.
    /// </summary>
    public PqcX509Certificate Sign(PqcX509Certificate issuer)
    {
        ArgumentNullException.ThrowIfNull(issuer);
        var now = DateTimeOffset.UtcNow;
        var notBefore = Max(now - BackdateAllowance, issuer.NotBefore);
        var notAfter = Min(now.AddYears(1), issuer.NotAfter);
        return Sign(issuer, notBefore, notAfter);
    }

    /// <summary>
    /// Issues a certificate signed by <paramref name="issuer"/>'s private key, as
    /// <see cref="CertificateRequest.Create(X509Certificate2, DateTimeOffset, DateTimeOffset, byte[])"/>. The result
    /// has no private key; use <see cref="PqcX509Certificate.CopyWithPrivateKey"/> if you hold it.
    /// </summary>
    /// <exception cref="ArgumentException">
    /// The issuer is not a CA (basicConstraints), is not allowed to sign certificates (keyUsage), or its validity
    /// period does not cover [<paramref name="notBefore"/>, <paramref name="notAfter"/>].
    /// </exception>
    public PqcX509Certificate Sign(PqcX509Certificate issuer, DateTimeOffset notBefore, DateTimeOffset notAfter, byte[]? serialNumber = null)
    {
        ArgumentNullException.ThrowIfNull(issuer);
        var issuerKey = issuer.PrivateKey
            ?? throw new ArgumentException("The issuer certificate has no private key.", nameof(issuer));
        if (!issuerKey.CanSign)
        {
            throw new ArgumentException($"The issuer's {issuerKey.AlgorithmName} key cannot sign certificates.", nameof(issuer));
        }

        if (issuer.GetExtension<X509BasicConstraintsExtension>() is { } bc && !bc.CertificateAuthority)
        {
            throw new ArgumentException("The issuer certificate is not a certificate authority (basicConstraints CA:false).", nameof(issuer));
        }

        if (issuer.GetExtension<X509KeyUsageExtension>() is { } ku && (ku.KeyUsages & X509KeyUsageFlags.KeyCertSign) == 0)
        {
            throw new ArgumentException("The issuer certificate's key usage does not permit signing certificates.", nameof(issuer));
        }

        if (X509Encoding.TruncateToSeconds(notBefore) < X509Encoding.TruncateToSeconds(issuer.NotBefore))
        {
            throw new ArgumentException("notBefore is earlier than the issuer's notBefore.", nameof(notBefore));
        }

        if (X509Encoding.TruncateToSeconds(notAfter) > X509Encoding.TruncateToSeconds(issuer.NotAfter))
        {
            throw new ArgumentException("notAfter is later than the issuer's notAfter.", nameof(notAfter));
        }

        byte[] serial = SerialOrRandom(serialNumber);
        var extensions = WithKeyIdentifiers(issuer, serial);
        byte[] der = Encode(issuer.SubjectName, issuerKey, notBefore, notAfter, serial, extensions);
        return PqcX509Certificate.FromDer(der);
    }

    // ---------------------------------------------------------------- PKCS#10

    /// <summary>
    /// Creates a DER PKCS#10 CertificationRequest signed by <see cref="PrivateKey"/>. Extensions go in a PKCS#9
    /// extensionRequest attribute.
    /// </summary>
    public byte[] CreateSigningRequest()
    {
        var privateKey = PrivateKey ?? throw new InvalidOperationException("Creating a signing request requires the private key.");
        if (!privateKey.CanSign)
        {
            // PKCS#10 proves possession with a signature; a KEM key needs another proof (e.g. CMP/CRMF indirect POP).
            throw new InvalidOperationException($"A {privateKey.AlgorithmName} key cannot sign, so it cannot make a PKCS#10 request; have the CA certify its public key directly.");
        }


        var info = new AsnWriter(AsnEncodingRules.DER);
        using (info.PushSequence())
        {
            info.WriteInteger(0);
            info.WriteEncodedValue(SubjectName.RawData);
            info.WriteEncodedValue(PublicKey.SubjectPublicKeyInfoSpan);
            using (info.PushSetOf(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true)))
            {
                if (CertificateExtensions.Count > 0)
                {
                    using (info.PushSequence())
                    {
                        info.WriteObjectIdentifier(PqcAlgorithms.Pkcs9ExtensionRequest);
                        using (info.PushSetOf())
                        {
                            X509Encoding.WriteExtensions(info, CertificateExtensions);
                        }
                    }
                }
            }
        }

        byte[] infoBytes = info.Encode();
        return WrapSigned(infoBytes, privateKey);
    }

    /// <summary>PEM "CERTIFICATE REQUEST".</summary>
    public string CreateSigningRequestPem() => PemHelper.Write(PemHelper.CertificateRequestLabel, CreateSigningRequest());

    /// <summary>
    /// Reads a PKCS#10 request (DER, or PEM "CERTIFICATE REQUEST"), as <see cref="CertificateRequest.LoadSigningRequest(byte[], HashAlgorithmName, CertificateRequestLoadOptions, RSASignaturePadding?)"/>.
    /// The signature is verified unless <see cref="CertificateRequestLoadOptions.SkipSignatureValidation"/> is set;
    /// requested extensions are only loaded with <see cref="CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions"/>,
    /// since a CA should decide which extensions it grants.
    /// </summary>
    public static PqcCertificateSigningRequest LoadSigningRequest(ReadOnlySpan<byte> data, CertificateRequestLoadOptions options = CertificateRequestLoadOptions.Default)
    {
        byte[] der = PqcX509Certificate.LooksLikePem(data)
            ? PemHelper.ReadFirst(PemHelper.GetText(data), PemHelper.CertificateRequestLabel, PemHelper.LegacyCertificateRequestLabel).Data
            : data.ToArray();

        try
        {
            var outer = new AsnReader(der, AsnEncodingRules.DER);
            var request = outer.ReadSequence();
            outer.ThrowIfNotEmpty();
            byte[] infoBytes = request.ReadEncodedValue().ToArray();
            var (signatureAlgorithm, _) = X509Encoding.ReadAlgorithmIdentifier(request);
            byte[] signature = request.ReadBitString(out int unusedBits);
            request.ThrowIfNotEmpty();

            var info = new AsnReader(infoBytes, AsnEncodingRules.DER).ReadSequence();
            if (info.ReadInteger() != 0)
            {
                throw new CryptographicException("Unsupported CertificationRequestInfo version.");
            }

            var subject = new X500DistinguishedName(info.ReadEncodedValue().Span);
            var publicKey = PqcPublicKey.ImportSubjectPublicKeyInfo(info.ReadEncodedValue().Span);

            if ((options & CertificateRequestLoadOptions.SkipSignatureValidation) == 0)
            {
                if (unusedBits != 0 || signatureAlgorithm != publicKey.Oid.Value || !publicKey.VerifyData(infoBytes, signature))
                {
                    throw new CryptographicException("The certificate signing request's signature is not valid.");
                }
            }

            var result = new PqcCertificateSigningRequest(subject, publicKey);
            var attributes = info.ReadSetOf(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true));
            info.ThrowIfNotEmpty();
            while (attributes.HasData)
            {
                var attribute = attributes.ReadSequence();
                string type = attribute.ReadObjectIdentifier();
                var values = attribute.ReadSetOf();
                if (type == PqcAlgorithms.Pkcs9ExtensionRequest &&
                    (options & CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions) != 0)
                {
                    foreach (var extension in X509Encoding.ReadExtensions(values))
                    {
                        result.CertificateExtensions.Add(extension);
                    }
                }
            }

            return result;
        }
        catch (AsnContentException ex)
        {
            throw new CryptographicException("The data is not a valid PKCS#10 certificate signing request.", ex);
        }
    }

    public static PqcCertificateSigningRequest LoadSigningRequestPem(string pem, CertificateRequestLoadOptions options = CertificateRequestLoadOptions.Default) =>
        LoadSigningRequest(System.Text.Encoding.ASCII.GetBytes(pem), options);

    public static PqcCertificateSigningRequest LoadSigningRequestFromFile(string path, CertificateRequestLoadOptions options = CertificateRequestLoadOptions.Default) =>
        LoadSigningRequest(File.ReadAllBytes(path), options);

    // ---------------------------------------------------------------- encoding

    private byte[] Encode(
        X500DistinguishedName issuerName,
        PqcPrivateKey signingKey,
        DateTimeOffset notBefore,
        DateTimeOffset notAfter,
        byte[] serial,
        List<X509Extension> extensions)
    {
        if (X509Encoding.TruncateToSeconds(notAfter) < X509Encoding.TruncateToSeconds(notBefore))
        {
            throw new ArgumentException("notAfter is earlier than notBefore.", nameof(notAfter));
        }

        var duplicate = extensions.GroupBy(e => e.Oid?.Value).FirstOrDefault(g => g.Count() > 1);
        if (duplicate is not null)
        {
            throw new InvalidOperationException($"Extension {duplicate.Key} was added more than once.");
        }

        var tbs = new AsnWriter(AsnEncodingRules.DER);
        using (tbs.PushSequence())
        {
            using (tbs.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true)))
            {
                tbs.WriteInteger(2); // v3
            }

            tbs.WriteInteger(serial);
            X509Encoding.WriteAlgorithmIdentifier(tbs, signingKey.SignatureAlgorithm.Value!);
            tbs.WriteEncodedValue(issuerName.RawData);
            using (tbs.PushSequence())
            {
                X509Encoding.WriteTime(tbs, notBefore);
                X509Encoding.WriteTime(tbs, notAfter);
            }

            tbs.WriteEncodedValue(SubjectName.RawData);
            tbs.WriteEncodedValue(PublicKey.SubjectPublicKeyInfoSpan);
            if (IssuerUniqueId is { } issuerUniqueId)
            {
                tbs.WriteBitString(issuerUniqueId, 0, new Asn1Tag(TagClass.ContextSpecific, 1));
            }

            if (SubjectUniqueId is { } subjectUniqueId)
            {
                tbs.WriteBitString(subjectUniqueId, 0, new Asn1Tag(TagClass.ContextSpecific, 2));
            }

            if (extensions.Count > 0)
            {
                using (tbs.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 3, isConstructed: true)))
                {
                    X509Encoding.WriteExtensions(tbs, extensions);
                }
            }
        }

        return WrapSigned(tbs.Encode(), signingKey);
    }

    /// <summary><c>SEQUENCE { toBeSigned, AlgorithmIdentifier, BIT STRING signature }</c> (certificate and PKCS#10 alike).</summary>
    private static byte[] WrapSigned(byte[] toBeSigned, PqcPrivateKey signingKey)
    {
        byte[] signature = signingKey.SignData(toBeSigned);
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteEncodedValue(toBeSigned);
            X509Encoding.WriteAlgorithmIdentifier(writer, signingKey.SignatureAlgorithm.Value!);
            writer.WriteBitString(signature);
        }

        return writer.Encode();
    }

    private static byte[] SerialOrRandom(byte[]? serialNumber) =>
        serialNumber is null ? X509Encoding.GenerateSerialNumber() : X509Encoding.NormalizeSerialNumber(serialNumber);

    /// <summary>
    /// The extensions plus a subject key identifier and an authority key identifier when absent. For a self-signed
    /// certificate (<paramref name="issuer"/> null) the AKI repeats the SKI and names the certificate itself.
    /// </summary>
    private List<X509Extension> WithKeyIdentifiers(PqcX509Certificate? issuer, byte[] serial)
    {
        var extensions = CertificateExtensions.ToList();
        byte[]? subjectKeyIdentifier = extensions.OfType<X509SubjectKeyIdentifierExtension>().FirstOrDefault()?.SubjectKeyIdentifierBytes.ToArray();
        if (subjectKeyIdentifier is null && SubjectKeyIdentifierMethod is { } method &&
            !extensions.Any(e => e.Oid?.Value == PqcAlgorithms.SubjectKeyIdentifier))
        {
            subjectKeyIdentifier = PqcExtensions.ComputeKeyIdentifier(PublicKey, method);
            extensions.Add(PqcExtensions.SubjectKeyIdentifier(subjectKeyIdentifier));
        }

        var parts = AuthorityKeyIdentifierParts;
        if (parts != PqcAuthorityKeyIdentifierParts.None && !extensions.Any(e => e.Oid?.Value == PqcAlgorithms.AuthorityKeyIdentifier))
        {
            // Self-signed: RFC 5280 4.2.1.1 lets it omit the AKI, but repeating the SKI makes chain building uniform.
            byte[]? keyId = issuer is null ? subjectKeyIdentifier : issuer.SubjectKeyIdentifier;
            bool withKeyId = (parts & PqcAuthorityKeyIdentifierParts.KeyIdentifier) != 0 && keyId is not null;
            bool withIssuer = (parts & PqcAuthorityKeyIdentifierParts.IssuerAndSerialNumber) != 0;
            var issuerIssuer = issuer?.IssuerName ?? SubjectName;
            byte[] issuerSerial = issuer?.SerialNumberBytes ?? serial;
            if (withKeyId && withIssuer)
            {
                extensions.Add(X509AuthorityKeyIdentifierExtension.Create(keyId!, issuerIssuer, issuerSerial));
            }
            else if (withKeyId)
            {
                extensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromSubjectKeyIdentifier(keyId!));
            }
            else if (withIssuer)
            {
                extensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromIssuerNameAndSerialNumber(issuerIssuer, issuerSerial));
            }
        }

        return extensions;
    }

    private void Replace(X509Extension extension)
    {
        for (int i = CertificateExtensions.Count - 1; i >= 0; i--)
        {
            if (CertificateExtensions[i].Oid?.Value == extension.Oid?.Value)
            {
                CertificateExtensions.RemoveAt(i);
            }
        }

        CertificateExtensions.Add(extension);
    }

    private static DateTimeOffset Max(DateTimeOffset a, DateTimeOffset b) => a > b ? a : b;

    private static DateTimeOffset Min(DateTimeOffset a, DateTimeOffset b) => a < b ? a : b;
}
