using System.Collections.ObjectModel;
using System.Security.Cryptography;
using System.Text;
using PqcCrypto.SQISign;

namespace PqcCrypto;

/// <summary>A list of certificates, the counterpart of <c>X509Certificate2Collection</c>.</summary>
public sealed class PqcX509CertificateCollection : Collection<PqcX509Certificate>, IDisposable
{
    public PqcX509CertificateCollection()
    {
    }

    public PqcX509CertificateCollection(IEnumerable<PqcX509Certificate> certificates)
        : base(certificates.ToList())
    {
    }

    /// <summary>Adds every "CERTIFICATE" block in <paramref name="pem"/> (other blocks are ignored).</summary>
    public void ImportFromPem(string pem)
    {
        foreach (var block in PemHelper.ReadAll(pem))
        {
            if (block.Label == PemHelper.CertificateLabel)
            {
                Add(PqcX509Certificate.FromDer(block.Data));
            }
        }
    }

    public void ImportFromPemFile(string path) => ImportFromPem(File.ReadAllText(path));

    /// <summary>All certificates as concatenated PEM "CERTIFICATE" blocks.</summary>
    public string ExportCertificatePems()
    {
        var sb = new StringBuilder();
        foreach (var certificate in this)
        {
            sb.Append(certificate.ExportCertificatePem());
        }

        return sb.ToString();
    }

    /// <summary>A PFX containing every certificate, plus the private keys of those that have one.</summary>
    public byte[] ExportPkcs12(string password, PbeParameters? pbeParameters = null) =>
        Pkcs12Codec.Export(this.ToList(), password, pbeParameters);

    /// <summary>Every certificate in a PFX, each with its private key attached when the file holds it.</summary>
    public static PqcX509CertificateCollection LoadPkcs12(ReadOnlySpan<byte> data, string? password) =>
        new(Pkcs12Codec.Import(data, password));

    public static PqcX509CertificateCollection LoadPkcs12FromFile(string path, string? password) =>
        LoadPkcs12(File.ReadAllBytes(path), password);

    /// <summary>Every certificate in a PEM file.</summary>
    public static PqcX509CertificateCollection LoadPemFile(string path)
    {
        var collection = new PqcX509CertificateCollection();
        collection.ImportFromPemFile(path);
        return collection;
    }

    /// <summary>Finds certificates whose subject equals <paramref name="subjectName"/> (DER comparison).</summary>
    public IEnumerable<PqcX509Certificate> FindBySubjectName(System.Security.Cryptography.X509Certificates.X500DistinguishedName subjectName) =>
        this.Where(c => c.SubjectName.RawData.AsSpan().SequenceEqual(subjectName.RawData));

    /// <summary>Disposes every certificate (and so every private key) in the collection.</summary>
    public void Dispose()
    {
        foreach (var certificate in this)
        {
            certificate.Dispose();
        }
    }
}
