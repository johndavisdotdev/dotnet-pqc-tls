using System.Formats.Asn1;
using System.Numerics;
using System.Security.Cryptography;
using PqcCrypto.SQISign;
using System.Security.Cryptography.X509Certificates;

namespace PqcCrypto;

/// <summary>DER helpers shared by certificates and certification requests (RFC 5280, RFC 2986).</summary>
internal static class X509Encoding
{
    /// <summary>RFC 5280 4.1.2.5: UTCTime through 2049, GeneralizedTime from 2050.</summary>
    public static void WriteTime(AsnWriter writer, DateTimeOffset value)
    {
        var utc = TruncateToSeconds(value);
        if (utc.Year is >= 1950 and < 2050)
        {
            writer.WriteUtcTime(utc);
        }
        else
        {
            writer.WriteGeneralizedTime(utc, omitFractionalSeconds: true);
        }
    }

    public static DateTimeOffset ReadTime(AsnReader reader)
    {
        var tag = reader.PeekTag();
        if (tag.HasSameClassAndValue(Asn1Tag.UtcTime))
        {
            return reader.ReadUtcTime();
        }

        if (tag.HasSameClassAndValue(Asn1Tag.GeneralizedTime))
        {
            return reader.ReadGeneralizedTime();
        }

        throw new CryptographicException("Expected UTCTime or GeneralizedTime.");
    }

    public static DateTimeOffset TruncateToSeconds(DateTimeOffset value)
    {
        var utc = value.ToUniversalTime();
        return new DateTimeOffset(utc.Ticks - utc.Ticks % TimeSpan.TicksPerSecond, TimeSpan.Zero);
    }

    /// <summary>Writes <c>Extensions ::= SEQUENCE SIZE (1..MAX) OF Extension</c>.</summary>
    public static void WriteExtensions(AsnWriter writer, IEnumerable<X509Extension> extensions)
    {
        using (writer.PushSequence())
        {
            foreach (var extension in extensions)
            {
                using (writer.PushSequence())
                {
                    writer.WriteObjectIdentifier(extension.Oid?.Value ?? throw new CryptographicException("Extension has no OID."));
                    if (extension.Critical)
                    {
                        writer.WriteBoolean(true);
                    }

                    writer.WriteOctetString(extension.RawData);
                }
            }
        }
    }

    /// <summary>Reads <c>Extensions</c>, returning the most specific .NET type for each well-known extension.</summary>
    public static List<X509Extension> ReadExtensions(AsnReader reader)
    {
        var result = new List<X509Extension>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var sequence = reader.ReadSequence();
        while (sequence.HasData)
        {
            var extension = sequence.ReadSequence();
            string oid = extension.ReadObjectIdentifier();
            bool critical = false;
            if (extension.PeekTag().HasSameClassAndValue(Asn1Tag.Boolean))
            {
                critical = extension.ReadBoolean();
            }

            byte[] value = extension.ReadOctetString();
            extension.ThrowIfNotEmpty();
            if (!seen.Add(oid))
            {
                // RFC 5280 4.2: a certificate MUST NOT include more than one instance of a particular extension.
                throw new CryptographicException($"Duplicate extension {oid}.");
            }

            result.Add(CreateTypedExtension(oid, value, critical));
        }

        return result;
    }

    public static X509Extension CreateTypedExtension(string oid, byte[] value, bool critical)
    {
        var data = new AsnEncodedData(oid, value);
        return oid switch
        {
            PqcAlgorithms.BasicConstraints => new X509BasicConstraintsExtension(data, critical),
            PqcAlgorithms.KeyUsage => new X509KeyUsageExtension(data, critical),
            PqcAlgorithms.ExtendedKeyUsage => new X509EnhancedKeyUsageExtension(data, critical),
            PqcAlgorithms.SubjectKeyIdentifier => new X509SubjectKeyIdentifierExtension(data, critical),
            PqcAlgorithms.AuthorityKeyIdentifier => new X509AuthorityKeyIdentifierExtension(value, critical),
            PqcAlgorithms.SubjectAltName => new X509SubjectAlternativeNameExtension(value, critical),
            _ => new X509Extension(data, critical),
        };
    }

    /// <summary>A random, positive, 16-byte serial number (RFC 5280 4.1.2.2, CA/B Forum 64+ bits of entropy).</summary>
    public static byte[] GenerateSerialNumber()
    {
        byte[] serial = RandomNumberGenerator.GetBytes(16);
        serial[0] = (byte)((serial[0] & 0x7F) | 0x01); // positive, and no leading zero octet
        return serial;
    }

    /// <summary>Validates a big-endian serial number and returns its minimal positive DER INTEGER content.</summary>
    public static byte[] NormalizeSerialNumber(ReadOnlySpan<byte> serial)
    {
        var value = new BigInteger(serial, isUnsigned: true, isBigEndian: true);
        if (value.IsZero)
        {
            throw new ArgumentException("The serial number must be positive.", nameof(serial));
        }

        byte[] encoded = value.ToByteArray(isUnsigned: false, isBigEndian: true);
        if (encoded.Length > 20)
        {
            throw new ArgumentException("The serial number must not exceed 20 octets (RFC 5280 4.1.2.2).", nameof(serial));
        }

        return encoded;
    }

    public static void WriteAlgorithmIdentifier(AsnWriter writer, string oid)
    {
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(oid);
        }
    }

    /// <summary>Reads an AlgorithmIdentifier, returning the OID and the raw parameters (if any).</summary>
    public static (string Oid, byte[]? Parameters) ReadAlgorithmIdentifier(AsnReader reader)
    {
        var sequence = reader.ReadSequence();
        string oid = sequence.ReadObjectIdentifier();
        byte[]? parameters = sequence.HasData ? sequence.ReadEncodedValue().ToArray() : null;
        sequence.ThrowIfNotEmpty();
        return (oid, parameters);
    }

    public static string ToHex(ReadOnlySpan<byte> bytes) => Convert.ToHexString(bytes);
}
