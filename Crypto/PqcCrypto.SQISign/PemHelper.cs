using System.Security.Cryptography;

namespace PqcCrypto.SQISign;

/// <summary>A decoded PEM block.</summary>
public readonly record struct PemBlock(string Label, byte[] Data);

/// <summary>Reads and writes RFC 7468 PEM text.</summary>
public static class PemHelper
{
    public const string PublicKeyLabel = "PUBLIC KEY";
    public const string PrivateKeyLabel = "PRIVATE KEY";
    public const string EncryptedPrivateKeyLabel = "ENCRYPTED PRIVATE KEY";
    public const string CertificateLabel = "CERTIFICATE";
    public const string CertificateRequestLabel = "CERTIFICATE REQUEST";
    public const string LegacyCertificateRequestLabel = "NEW CERTIFICATE REQUEST";

    /// <summary>Writes <paramref name="data"/> as PEM, with a trailing newline.</summary>
    public static string Write(string label, ReadOnlySpan<byte> data) =>
        new string(PemEncoding.Write(label, data)) + "\n";

    /// <summary>Enumerates every well-formed PEM block in <paramref name="pem"/>, in order.</summary>
    public static IEnumerable<PemBlock> ReadAll(string pem)
    {
        ArgumentNullException.ThrowIfNull(pem);
        int offset = 0;
        while (offset < pem.Length)
        {
            if (!PemEncoding.TryFind(pem.AsSpan(offset), out PemFields fields))
            {
                yield break;
            }

            string label = pem.Substring(offset + fields.Label.Start.Value, fields.Label.End.Value - fields.Label.Start.Value);
            byte[] data = Convert.FromBase64String(pem.Substring(
                offset + fields.Base64Data.Start.Value,
                fields.Base64Data.End.Value - fields.Base64Data.Start.Value));
            offset += fields.Location.End.Value;
            yield return new PemBlock(label, data);
        }
    }

    /// <summary>True if <paramref name="data"/> (after whitespace and a UTF-8 BOM) starts with a PEM header.</summary>
    public static bool LooksLikePem(ReadOnlySpan<byte> data)
    {
        var trimmed = data.TrimStart(" \t\r\n"u8);
        if (trimmed.StartsWith((ReadOnlySpan<byte>)[0xEF, 0xBB, 0xBF]))
        {
            trimmed = trimmed[3..];
        }

        return trimmed.StartsWith("-----BEGIN "u8);
    }

    /// <summary>
    /// The text of PEM file contents, for <see cref="ReadAll"/> and <see cref="ReadFirst"/>: decoded as UTF-8 without a
    /// leading UTF-8 BOM. (<see cref="LooksLikePem"/> accepts a BOM, but the BOM must not reach the parser: a PEM header
    /// is only found at the start of the text or after whitespace.)
    /// </summary>
    public static string GetText(ReadOnlySpan<byte> data)
    {
        ReadOnlySpan<byte> bom = [0xEF, 0xBB, 0xBF];
        return System.Text.Encoding.UTF8.GetString(data.StartsWith(bom) ? data[bom.Length..] : data);
    }

    /// <summary>Returns the first block whose label is one of <paramref name="labels"/>, or throws.</summary>
    public static PemBlock ReadFirst(string pem, params ReadOnlySpan<string> labels)
    {
        var wanted = labels.ToArray();
        foreach (var block in ReadAll(pem))
        {
            if (Array.IndexOf(wanted, block.Label) >= 0)
            {
                return block;
            }
        }

        throw new CryptographicException($"No PEM block labelled {string.Join(" or ", wanted.Select(l => $"'{l}'"))} was found.");
    }
}
