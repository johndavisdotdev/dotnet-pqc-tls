using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using PqcCrypto.SQISign;

namespace PqcCrypto;

/// <summary>
/// An X.509 v3 certificate that may use a post-quantum signature algorithm, the counterpart of
/// <see cref="X509Certificate2"/>. Instances are immutable; <see cref="CopyWithPrivateKey"/> returns a new instance.
/// </summary>
/// <remarks>
/// Load with <see cref="LoadCertificate(ReadOnlySpan{byte})"/>, <see cref="LoadPkcs12(ReadOnlySpan{byte}, string?)"/>,
/// <see cref="CreateFromPem(string, string?)"/> and friends (mirroring <see cref="X509CertificateLoader"/>); save with
/// <see cref="Export(X509ContentType, string?)"/>, <see cref="ExportCertificatePem"/> and <see cref="ExportPkcs12"/>.
/// Disposing a certificate disposes the private key it carries, if any.
/// </remarks>
public sealed class PqcX509Certificate : IDisposable, IEquatable<PqcX509Certificate>
{
    private readonly byte[] rawData;
    private readonly byte[] tbsCertificate;
    private readonly byte[] signature;
    private readonly byte[] serialNumber;
    private readonly List<X509Extension> extensions;

    private PqcX509Certificate(byte[] rawData)
    {
        this.rawData = rawData;
        try
        {
            var outer = new AsnReader(rawData, AsnEncodingRules.DER);
            var certificate = outer.ReadSequence();
            outer.ThrowIfNotEmpty();

            tbsCertificate = certificate.ReadEncodedValue().ToArray();
            var (outerAlgorithm, outerParameters) = X509Encoding.ReadAlgorithmIdentifier(certificate);
            signature = certificate.ReadBitString(out int unusedBits);
            certificate.ThrowIfNotEmpty();
            if (unusedBits != 0)
            {
                throw new CryptographicException("The certificate signature has unused bits.");
            }

            var tbs = new AsnReader(tbsCertificate, AsnEncodingRules.DER).ReadSequence();
            var versionTag = new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true);
            Version = 1;
            if (tbs.PeekTag().HasSameClassAndValue(versionTag))
            {
                var explicitVersion = tbs.ReadSequence(versionTag);
                Version = (int)explicitVersion.ReadInteger() + 1;
                explicitVersion.ThrowIfNotEmpty();
            }

            serialNumber = tbs.ReadIntegerBytes().ToArray();
            var (innerAlgorithm, innerParameters) = X509Encoding.ReadAlgorithmIdentifier(tbs);
            if (innerAlgorithm != outerAlgorithm ||
                !(innerParameters ?? []).AsSpan().SequenceEqual(outerParameters ?? []))
            {
                // RFC 5280 4.1.1.2: signatureAlgorithm MUST match TBSCertificate.signature.
                throw new CryptographicException("The certificate's two signature algorithm identifiers differ.");
            }

            SignatureAlgorithm = new Oid(innerAlgorithm, PqcAlgorithms.GetFriendlyName(innerAlgorithm));
            IssuerName = new X500DistinguishedName(tbs.ReadEncodedValue().Span);
            var validity = tbs.ReadSequence();
            NotBefore = X509Encoding.ReadTime(validity);
            NotAfter = X509Encoding.ReadTime(validity);
            validity.ThrowIfNotEmpty();
            SubjectName = new X500DistinguishedName(tbs.ReadEncodedValue().Span);
            PublicKey = PqcPublicKey.ImportSubjectPublicKeyInfo(tbs.ReadEncodedValue().Span);

            extensions = [];
            var issuerUniqueId = new Asn1Tag(TagClass.ContextSpecific, 1);
            var subjectUniqueId = new Asn1Tag(TagClass.ContextSpecific, 2);
            var extensionsTag = new Asn1Tag(TagClass.ContextSpecific, 3, isConstructed: true);
            while (tbs.HasData)
            {
                var tag = tbs.PeekTag();
                if (tag.HasSameClassAndValue(issuerUniqueId))
                {
                    IssuerUniqueId = tbs.ReadBitString(out _, issuerUniqueId);
                }
                else if (tag.HasSameClassAndValue(subjectUniqueId))
                {
                    SubjectUniqueId = tbs.ReadBitString(out _, subjectUniqueId);
                }
                else if (tag.HasSameClassAndValue(extensionsTag))
                {
                    var explicitExtensions = tbs.ReadSequence(extensionsTag);
                    extensions = X509Encoding.ReadExtensions(explicitExtensions);
                    explicitExtensions.ThrowIfNotEmpty();
                }
                else
                {
                    throw new CryptographicException("Unexpected field in TBSCertificate.");
                }
            }
        }
        catch (AsnContentException ex)
        {
            throw new CryptographicException("The data is not a valid DER-encoded X.509 certificate.", ex);
        }
    }

    private PqcX509Certificate(PqcX509Certificate source, PqcPrivateKey? privateKey)
    {
        rawData = source.rawData;
        tbsCertificate = source.tbsCertificate;
        signature = source.signature;
        serialNumber = source.serialNumber;
        extensions = source.extensions;
        Version = source.Version;
        SignatureAlgorithm = source.SignatureAlgorithm;
        IssuerName = source.IssuerName;
        SubjectName = source.SubjectName;
        NotBefore = source.NotBefore;
        NotAfter = source.NotAfter;
        PublicKey = source.PublicKey;
        IssuerUniqueId = source.IssuerUniqueId;
        SubjectUniqueId = source.SubjectUniqueId;
        PrivateKey = privateKey;
    }

    /// <summary>The issuerUniqueID field (RFC 5280 4.1.2.8), if present.</summary>
    public byte[]? IssuerUniqueId { get; }

    /// <summary>The subjectUniqueID field (RFC 5280 4.1.2.8), if present.</summary>
    public byte[]? SubjectUniqueId { get; }

    /// <summary>X.509 version (3 for certificates created by this library).</summary>
    public int Version { get; }

    /// <summary>Big-endian serial number as an uppercase hex string, as <see cref="X509Certificate2.SerialNumber"/>.</summary>
    public string SerialNumber => Convert.ToHexString(serialNumber);

    /// <summary>Big-endian serial number bytes (a copy).</summary>
    public byte[] SerialNumberBytes => serialNumber.ToArray();

    public X500DistinguishedName SubjectName { get; }
    public X500DistinguishedName IssuerName { get; }
    public string Subject => SubjectName.Name;
    public string Issuer => IssuerName.Name;

    /// <summary>Start of the validity period (UTC).</summary>
    public DateTimeOffset NotBefore { get; }

    /// <summary>End of the validity period (UTC).</summary>
    public DateTimeOffset NotAfter { get; }

    public Oid SignatureAlgorithm { get; }
    public PqcPublicKey PublicKey { get; }

    /// <summary>The private key, when one was attached by <see cref="CopyWithPrivateKey"/> or loaded from PFX/PEM.</summary>
    public PqcPrivateKey? PrivateKey { get; }

    public bool HasPrivateKey => PrivateKey is not null;

    /// <summary>The certificate's extensions, typed where .NET has a type (e.g. <see cref="X509BasicConstraintsExtension"/>).</summary>
    public IReadOnlyList<X509Extension> Extensions => extensions;

    /// <summary>The DER encoding of the certificate (a copy).</summary>
    public byte[] RawData => rawData.ToArray();

    internal ReadOnlySpan<byte> RawDataSpan => rawData;

    /// <summary>SHA-384 fingerprint of the DER certificate, as uppercase hex. (.NET's own Thumbprint is SHA-1.)</summary>
    public string Thumbprint => GetCertHashString(HashAlgorithmName.SHA384);

    public byte[] GetCertHash(HashAlgorithmName hashAlgorithm) => CryptographicOperations.HashData(hashAlgorithm, rawData);

    public string GetCertHashString(HashAlgorithmName hashAlgorithm) => Convert.ToHexString(GetCertHash(hashAlgorithm));

    public T? GetExtension<T>() where T : X509Extension => extensions.OfType<T>().FirstOrDefault();

    public X509Extension? GetExtension(string oid) => extensions.FirstOrDefault(e => e.Oid?.Value == oid);

    /// <summary>True if the basic constraints extension marks this as a CA certificate.</summary>
    public bool IsCertificateAuthority => GetExtension<X509BasicConstraintsExtension>()?.CertificateAuthority == true;

    /// <summary>The subject key identifier, if present.</summary>
    public byte[]? SubjectKeyIdentifier =>
        GetExtension<X509SubjectKeyIdentifierExtension>()?.SubjectKeyIdentifierBytes.ToArray();

    /// <summary>The authority key identifier's keyIdentifier, if present.</summary>
    public byte[]? AuthorityKeyIdentifier =>
        GetExtension<X509AuthorityKeyIdentifierExtension>()?.KeyIdentifier?.ToArray();

    /// <summary>Subject and issuer names are equal (the certificate may be a self-signed root).</summary>
    public bool IsSelfIssued => SubjectName.RawData.AsSpan().SequenceEqual(IssuerName.RawData);

    /// <summary>Self-issued, and the signature verifies with the certificate's own public key.</summary>
    public bool IsSelfSigned => IsSelfIssued && PublicKey.IsSupported && VerifySignature(PublicKey);

    /// <summary>Verifies this certificate's signature with <paramref name="issuerKey"/>.</summary>
    public bool VerifySignature(PqcPublicKey issuerKey)
    {
        ArgumentNullException.ThrowIfNull(issuerKey);
        // Pure signature schemes: the AlgorithmIdentifier must be exactly the key's algorithm.
        if (SignatureAlgorithm.Value != issuerKey.Oid.Value)
        {
            return false;
        }

        return issuerKey.VerifyData(tbsCertificate, signature);
    }

    /// <summary>Verifies this certificate's signature with <paramref name="issuer"/>'s public key.</summary>
    public bool VerifySignature(PqcX509Certificate issuer) => VerifySignature(issuer.PublicKey);

    /// <summary>
    /// Returns a new certificate that carries a copy of <paramref name="privateKey"/>, as
    /// <c>X509Certificate2.CopyWithPrivateKey</c>. The key must match the certificate's public key. The caller keeps
    /// ownership of <paramref name="privateKey"/>; the new certificate owns (and disposes) its own copy.
    /// </summary>
    public PqcX509Certificate CopyWithPrivateKey(PqcPrivateKey privateKey)
    {
        ArgumentNullException.ThrowIfNull(privateKey);
        if (HasPrivateKey)
        {
            throw new InvalidOperationException("The certificate already has an associated private key.");
        }

        if (!privateKey.PublicKey.Equals(PublicKey))
        {
            throw new ArgumentException("The private key does not match the certificate's public key.", nameof(privateKey));
        }

        return new PqcX509Certificate(this, privateKey.Clone());
    }

    /// <summary>Returns a copy without the private key.</summary>
    public PqcX509Certificate WithoutPrivateKey() => new(this, privateKey: null);

    /// <summary>Takes ownership of <paramref name="privateKey"/> without copying it (internal loaders only).</summary>
    internal PqcX509Certificate WithOwnedPrivateKey(PqcPrivateKey privateKey)
    {
        if (!privateKey.PublicKey.Equals(PublicKey))
        {
            throw new CryptographicException("The private key does not match the certificate's public key.");
        }

        return new PqcX509Certificate(this, privateKey);
    }

    /// <summary>Signs <paramref name="request"/> with this (CA) certificate. See <see cref="PqcCertificateSigningRequest.Sign(PqcX509Certificate, DateTimeOffset, DateTimeOffset, byte[])"/>.</summary>
    public PqcX509Certificate SignCertificate(PqcCertificateSigningRequest request, DateTimeOffset notBefore, DateTimeOffset notAfter, byte[]? serialNumber = null)
    {
        ArgumentNullException.ThrowIfNull(request);
        return request.Sign(this, notBefore, notAfter, serialNumber);
    }

    /// <inheritdoc cref="PqcCertificateSigningRequest.Sign(PqcX509Certificate)"/>
    public PqcX509Certificate SignCertificate(PqcCertificateSigningRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        return request.Sign(this);
    }

    // ---------------------------------------------------------------- export

    /// <summary>
    /// Exports the certificate. <see cref="X509ContentType.Cert"/> gives DER; <see cref="X509ContentType.Pfx"/>
    /// (= Pkcs12) gives a PFX that includes the private key when there is one.
    /// </summary>
    public byte[] Export(X509ContentType contentType, string? password = null) => contentType switch
    {
        X509ContentType.Cert => RawData,
        X509ContentType.Pfx => ExportPkcs12(password ?? string.Empty),
        _ => throw new NotSupportedException($"Export as {contentType} is not supported."),
    };

    /// <summary>PEM "CERTIFICATE".</summary>
    public string ExportCertificatePem() => PemHelper.Write(PemHelper.CertificateLabel, rawData);

    /// <summary>
    /// Exports a PFX containing this certificate, its private key (if present) and <paramref name="chain"/>
    /// (typically the issuing CA certificates). Certificates are in a PBES2-encrypted SafeContents, the key in a
    /// shrouded key bag, and the whole is sealed with an HMAC.
    /// </summary>
    public byte[] ExportPkcs12(string password, IEnumerable<PqcX509Certificate>? chain = null, PbeParameters? pbeParameters = null) =>
        Pkcs12Codec.Export([this, .. chain ?? []], password, pbeParameters);

    // ---------------------------------------------------------------- load

    /// <summary>Loads a single certificate from DER or PEM data (no private key).</summary>
    public static PqcX509Certificate LoadCertificate(ReadOnlySpan<byte> data)
    {
        if (LooksLikePem(data))
        {
            return CreateFromPem(PemHelper.GetText(data));
        }

        byte[] der = data.ToArray();
        AsnDecoder.ReadEncodedValue(der, AsnEncodingRules.DER, out _, out _, out int consumed);
        if (consumed != der.Length)
        {
            throw new CryptographicException("Trailing data after the certificate.");
        }

        return new PqcX509Certificate(der);
    }

    public static PqcX509Certificate LoadCertificateFromFile(string path) => LoadCertificate(File.ReadAllBytes(path));

    /// <summary>
    /// Loads the certificate that has a private key from a PFX (or, if none has one, the first certificate).
    /// Use <see cref="PqcX509CertificateCollection.LoadPkcs12"/> to get every certificate in the file.
    /// </summary>
    public static PqcX509Certificate LoadPkcs12(ReadOnlySpan<byte> data, string? password)
    {
        var collection = PqcX509CertificateCollection.LoadPkcs12(data, password);
        var selected = collection.FirstOrDefault(c => c.HasPrivateKey) ?? collection.FirstOrDefault()
            ?? throw new CryptographicException("The PFX contains no certificates.");
        foreach (var other in collection)
        {
            if (!ReferenceEquals(other, selected))
            {
                other.Dispose();
            }
        }

        return selected;
    }

    public static PqcX509Certificate LoadPkcs12FromFile(string path, string? password) => LoadPkcs12(File.ReadAllBytes(path), password);

    /// <summary>
    /// Creates a certificate from the first "CERTIFICATE" in <paramref name="certPem"/>, attaching the private key in
    /// <paramref name="keyPem"/> if given (as <c>X509Certificate2.CreateFromPem</c>).
    /// </summary>
    public static PqcX509Certificate CreateFromPem(string certPem, string? keyPem = null) =>
        CreateFromPemCore(certPem, keyPem, password: null);

    /// <summary>As <see cref="CreateFromPem"/>, with a password-protected "ENCRYPTED PRIVATE KEY".</summary>
    public static PqcX509Certificate CreateFromEncryptedPem(string certPem, string keyPem, string password) =>
        CreateFromPemCore(certPem, keyPem, password);

    public static PqcX509Certificate CreateFromPemFile(string certPemFilePath, string? keyPemFilePath = null) =>
        CreateFromPem(File.ReadAllText(certPemFilePath), keyPemFilePath is null ? null : File.ReadAllText(keyPemFilePath));

    public static PqcX509Certificate CreateFromEncryptedPemFile(string certPemFilePath, string password, string? keyPemFilePath = null)
    {
        string certPem = File.ReadAllText(certPemFilePath);
        string keyPem = keyPemFilePath is null ? certPem : File.ReadAllText(keyPemFilePath);
        return CreateFromEncryptedPem(certPem, keyPem, password);
    }

    internal static PqcX509Certificate FromDer(byte[] der) => new(der);

    private static PqcX509Certificate CreateFromPemCore(string certPem, string? keyPem, string? password)
    {
        var certificate = new PqcX509Certificate(PemHelper.ReadFirst(certPem, PemHelper.CertificateLabel).Data);
        if (keyPem is null)
        {
            return certificate;
        }

        var key = PqcPrivateKey.FromPem(keyPem, password);
        try
        {
            return certificate.WithOwnedPrivateKey(key);
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }

    internal static bool LooksLikePem(ReadOnlySpan<byte> data) => PemHelper.LooksLikePem(data);

    // ---------------------------------------------------------------- identity

    public bool Equals(PqcX509Certificate? other) => other is not null && rawData.AsSpan().SequenceEqual(other.rawData);

    public override bool Equals(object? obj) => obj is PqcX509Certificate other && Equals(other);

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.AddBytes(rawData);
        return hash.ToHashCode();
    }

    public void Dispose() => PrivateKey?.Dispose();

    public override string ToString() => ToString(verbose: false);

    public string ToString(bool verbose)
    {
        var sb = new System.Text.StringBuilder();
        sb.AppendLine($"[Subject]{Environment.NewLine}  {Subject}");
        sb.AppendLine($"[Issuer]{Environment.NewLine}  {Issuer}");
        sb.AppendLine($"[Serial Number]{Environment.NewLine}  {SerialNumber}");
        sb.AppendLine($"[Not Before]{Environment.NewLine}  {NotBefore:u}");
        sb.AppendLine($"[Not After]{Environment.NewLine}  {NotAfter:u}");
        sb.AppendLine($"[Thumbprint (SHA-384)]{Environment.NewLine}  {Thumbprint}");
        if (verbose)
        {
            sb.AppendLine($"[Signature Algorithm]{Environment.NewLine}  {SignatureAlgorithm.FriendlyName} ({SignatureAlgorithm.Value})");
            sb.AppendLine($"[Public Key]{Environment.NewLine}  {PublicKey.AlgorithmName} ({PublicKey.Oid.Value}), {PublicKey.EncodedKeyValue.Length} bytes");
            sb.AppendLine($"[Private Key]{Environment.NewLine}  {(HasPrivateKey ? "present" : "none")}");
            if (IssuerUniqueId is { } issuerUniqueId)
            {
                sb.AppendLine($"[Issuer Unique ID]{Environment.NewLine}  {Convert.ToHexString(issuerUniqueId)}");
            }

            if (SubjectUniqueId is { } subjectUniqueId)
            {
                sb.AppendLine($"[Subject Unique ID]{Environment.NewLine}  {Convert.ToHexString(subjectUniqueId)}");
            }

            foreach (var extension in extensions)
            {
                sb.AppendLine($"[{PqcExtensions.GetName(extension.Oid?.Value)}{(extension.Critical ? ", critical" : "")}]");
                foreach (var line in PqcExtensions.Describe(extension))
                {
                    sb.AppendLine($"  {line}");
                }
            }
        }

        return sb.ToString();
    }

    /// <summary>A one-line, human-readable rendering of a certificate extension.</summary>
    public static string FormatExtension(X509Extension extension) => string.Join("; ", PqcExtensions.Describe(extension));
}
