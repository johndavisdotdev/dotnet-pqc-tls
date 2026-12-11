using System.Formats.Asn1;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace PqcCrypto;

/// <summary>The GeneralName CHOICE alternatives (RFC 5280 4.2.1.6) this library reads and writes.</summary>
public enum PqcGeneralNameType
{
    OtherName = 0,
    Rfc822Name = 1,
    DnsName = 2,
    DirectoryName = 4,
    Uri = 6,
    IPAddress = 7,
    RegisteredId = 8,
}

/// <summary>
/// One GeneralName, as used in subjectAltName, issuerAltName, nameConstraints, CRL distribution points and the
/// authority key identifier. The text form follows OpenSSL: <c>DNS:host</c>, <c>IP:192.0.2.1</c> (or
/// <c>IP:10.0.0.0/8</c> in name constraints), <c>email:user@host</c>, <c>URI:https://…</c>, <c>dirName:CN=…, O=…</c>,
/// <c>RID:1.2.3</c>, <c>UPN:user@realm</c>, and <c>otherName:&lt;oid&gt;;UTF8:&lt;text&gt;</c> or
/// <c>otherName:&lt;oid&gt;;DER:&lt;hex&gt;</c>.
/// </summary>
public sealed class PqcGeneralName : IEquatable<PqcGeneralName>
{
    /// <summary>Microsoft user principal name (an otherName type), 1.3.6.1.4.1.311.20.2.3.</summary>
    public const string UserPrincipalNameOid = "1.3.6.1.4.1.311.20.2.3";

    private readonly byte[] encoded;

    private PqcGeneralName(PqcGeneralNameType type, string value, byte[] encoded)
    {
        Type = type;
        Value = value;
        this.encoded = encoded;
    }

    public PqcGeneralNameType Type { get; }

    /// <summary>The value in text form (without the type prefix).</summary>
    public string Value { get; }

    /// <summary>The DER encoding of the GeneralName (tag included).</summary>
    public ReadOnlySpan<byte> Encoded => encoded;

    public static PqcGeneralName Dns(string name)
    {
        RequireIA5(name, "DNS name");
        return Create(PqcGeneralNameType.DnsName, name, w => w.WriteCharacterString(UniversalTagNumber.IA5String, name, Context(2)));
    }

    public static PqcGeneralName Email(string address)
    {
        RequireIA5(address, "email address");
        return Create(PqcGeneralNameType.Rfc822Name, address, w => w.WriteCharacterString(UniversalTagNumber.IA5String, address, Context(1)));
    }

    public static PqcGeneralName FromUri(string uri)
    {
        RequireIA5(uri, "URI");
        return Create(PqcGeneralNameType.Uri, uri, w => w.WriteCharacterString(UniversalTagNumber.IA5String, uri, Context(6)));
    }

    public static PqcGeneralName Directory(X500DistinguishedName name) =>
        Create(PqcGeneralNameType.DirectoryName, name.Name, w =>
        {
            // directoryName is [4] EXPLICIT, because Name is itself a CHOICE.
            using (w.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 4, isConstructed: true)))
            {
                w.WriteEncodedValue(name.RawData);
            }
        });

    public static PqcGeneralName RegisteredId(string oid)
    {
        _ = new Oid(oid); // syntax check happens in the writer
        return Create(PqcGeneralNameType.RegisteredId, oid, w => w.WriteObjectIdentifier(oid, Context(8)));
    }

    /// <summary>An iPAddress: an address, or (for name constraints) an address with a prefix length (<c>10.0.0.0/8</c>).</summary>
    public static PqcGeneralName IP(IPAddress address, int? prefixLength = null)
    {
        byte[] bytes = address.GetAddressBytes();
        string text = address.ToString();
        if (prefixLength is { } prefix)
        {
            if (prefix < 0 || prefix > bytes.Length * 8)
            {
                throw new ArgumentOutOfRangeException(nameof(prefixLength), $"A prefix length for {address.AddressFamily} must be 0..{bytes.Length * 8}.");
            }

            byte[] mask = new byte[bytes.Length];
            for (int i = 0; i < prefix; i++)
            {
                mask[i / 8] |= (byte)(0x80 >> (i % 8));
            }

            for (int i = 0; i < bytes.Length; i++)
            {
                bytes[i] &= mask[i];
            }

            text = $"{new IPAddress(bytes)}/{prefix}";
            bytes = [.. bytes, .. mask];
        }

        return Create(PqcGeneralNameType.IPAddress, text, w => w.WriteOctetString(bytes, Context(7)));
    }

    /// <summary>An otherName whose value is a UTF8String (as the UPN is).</summary>
    public static PqcGeneralName Other(string typeOid, string utf8Value)
    {
        var value = new AsnWriter(AsnEncodingRules.DER);
        value.WriteCharacterString(UniversalTagNumber.UTF8String, utf8Value);
        return Other(typeOid, value.Encode(), typeOid == UserPrincipalNameOid ? utf8Value : $"{typeOid};UTF8:{utf8Value}");
    }

    /// <summary>An otherName with an arbitrary DER value.</summary>
    public static PqcGeneralName Other(string typeOid, byte[] derValue) =>
        Other(typeOid, derValue, $"{typeOid};DER:{Convert.ToHexString(derValue)}");

    public static PqcGeneralName UserPrincipalName(string upn) => Other(UserPrincipalNameOid, upn);

    private static PqcGeneralName Other(string typeOid, byte[] derValue, string text)
    {
        new AsnReader(derValue, AsnEncodingRules.DER).ReadEncodedValue(); // must be one DER value
        var type = typeOid == UserPrincipalNameOid ? "UPN" : "otherName";
        return Create(PqcGeneralNameType.OtherName, text, w =>
        {
            using (w.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true)))
            {
                w.WriteObjectIdentifier(typeOid);
                using (w.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true)))
                {
                    w.WriteEncodedValue(derValue);
                }
            }
        }, type);
    }

    /// <summary>Parses the OpenSSL-style text form (see the class remarks). The type prefix is case-insensitive.</summary>
    /// <param name="text">For example <c>DNS:example.com</c>.</param>
    /// <param name="allowSubnet">True for name constraints, where <c>IP:</c> takes an address with a <c>/prefix</c>.</param>
    public static PqcGeneralName Parse(string text, bool allowSubnet = false)
    {
        ArgumentNullException.ThrowIfNull(text);
        int colon = text.IndexOf(':');
        if (colon <= 0)
        {
            throw new FormatException($"'{text}' is not a general name; expected TYPE:value, e.g. DNS:example.com.");
        }

        string type = text[..colon].Trim();
        string value = text[(colon + 1)..].Trim();
        if (value.Length == 0)
        {
            throw new FormatException($"'{text}' has an empty value.");
        }

        switch (type.ToUpperInvariant())
        {
            case "DNS":
                return Dns(value);
            case "EMAIL" or "RFC822" or "MAIL":
                return Email(value);
            case "URI" or "URL":
                return FromUri(value);
            case "DIRNAME" or "DN":
                return Directory(new X500DistinguishedName(value));
            case "RID":
                return RegisteredId(value);
            case "UPN":
                return UserPrincipalName(value);
            case "IP":
                {
                    int slash = value.IndexOf('/');
                    if (slash >= 0)
                    {
                        if (!allowSubnet)
                        {
                            throw new FormatException($"'{text}': an address range (/prefix) is only allowed in name constraints.");
                        }

                        return IP(ParseAddress(value[..slash], text), int.TryParse(value[(slash + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out int p)
                            ? p : throw new FormatException($"'{text}' has an invalid prefix length."));
                    }

                    if (allowSubnet)
                    {
                        throw new FormatException($"'{text}': name constraints need an address range, e.g. IP:10.0.0.0/8.");
                    }

                    return IP(ParseAddress(value, text));
                }

            case "OTHERNAME":
                {
                    // otherName:<oid>;UTF8:<text>  |  otherName:<oid>;DER:<hex>
                    int semi = value.IndexOf(';');
                    if (semi <= 0)
                    {
                        throw new FormatException($"'{text}': expected otherName:<oid>;UTF8:<text> or otherName:<oid>;DER:<hex>.");
                    }

                    string oid = value[..semi].Trim();
                    string rest = value[(semi + 1)..];
                    if (rest.StartsWith("UTF8:", StringComparison.OrdinalIgnoreCase))
                    {
                        return Other(oid, rest[5..]);
                    }

                    if (rest.StartsWith("DER:", StringComparison.OrdinalIgnoreCase))
                    {
                        return Other(oid, Convert.FromHexString(rest[4..].Replace(":", "", StringComparison.Ordinal).Trim()));
                    }

                    throw new FormatException($"'{text}': the otherName value must start with UTF8: or DER:.");
                }

            default:
                throw new FormatException($"'{text}': unknown name type '{type}' (use DNS, IP, email, URI, dirName, RID, UPN or otherName).");
        }
    }

    /// <summary>Reads one GeneralName.</summary>
    public static PqcGeneralName Read(AsnReader reader)
    {
        byte[] encoded = reader.ReadEncodedValue().ToArray();
        var inner = new AsnReader(encoded, AsnEncodingRules.DER);
        var tag = inner.PeekTag();
        if (tag.TagClass != TagClass.ContextSpecific)
        {
            throw new CryptographicException("A GeneralName must be context-tagged.");
        }

        switch (tag.TagValue)
        {
            case 0:
                {
                    var other = inner.ReadSequence(tag);
                    string oid = other.ReadObjectIdentifier();
                    var explicitValue = other.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true));
                    byte[] value = explicitValue.ReadEncodedValue().ToArray();
                    string text;
                    var valueReader = new AsnReader(value, AsnEncodingRules.DER);
                    if (valueReader.PeekTag().HasSameClassAndValue(new Asn1Tag(UniversalTagNumber.UTF8String)))
                    {
                        string s = valueReader.ReadCharacterString(UniversalTagNumber.UTF8String);
                        text = oid == UserPrincipalNameOid ? s : $"{oid};UTF8:{s}";
                    }
                    else
                    {
                        text = $"{oid};DER:{Convert.ToHexString(value)}";
                    }

                    return new PqcGeneralName(PqcGeneralNameType.OtherName, text, encoded) { otherTypeOid = oid };
                }

            case 1:
                return new PqcGeneralName(PqcGeneralNameType.Rfc822Name, inner.ReadCharacterString(UniversalTagNumber.IA5String, Context(1)), encoded);
            case 2:
                return new PqcGeneralName(PqcGeneralNameType.DnsName, inner.ReadCharacterString(UniversalTagNumber.IA5String, Context(2)), encoded);
            case 4:
                {
                    var explicitName = inner.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 4, isConstructed: true));
                    var name = new X500DistinguishedName(explicitName.ReadEncodedValue().Span);
                    return new PqcGeneralName(PqcGeneralNameType.DirectoryName, name.Name, encoded);
                }

            case 6:
                return new PqcGeneralName(PqcGeneralNameType.Uri, inner.ReadCharacterString(UniversalTagNumber.IA5String, Context(6)), encoded);
            case 7:
                {
                    byte[] bytes = inner.ReadOctetString(Context(7));
                    string text = bytes.Length switch
                    {
                        4 or 16 => new IPAddress(bytes).ToString(),
                        8 or 32 => $"{new IPAddress(bytes[..(bytes.Length / 2)])}/{PrefixLength(bytes[(bytes.Length / 2)..])}",
                        _ => "invalid:" + Convert.ToHexString(bytes),
                    };
                    return new PqcGeneralName(PqcGeneralNameType.IPAddress, text, encoded);
                }

            case 8:
                return new PqcGeneralName(PqcGeneralNameType.RegisteredId, inner.ReadObjectIdentifier(Context(8)), encoded);
            default:
                // x400Address [3] and ediPartyName [5]: kept opaque.
                return new PqcGeneralName((PqcGeneralNameType)tag.TagValue, Convert.ToHexString(encoded), encoded);
        }
    }

    /// <summary>Reads a GeneralNames SEQUENCE.</summary>
    public static List<PqcGeneralName> ReadGeneralNames(AsnReader reader, Asn1Tag? tag = null)
    {
        var sequence = reader.ReadSequence(tag);
        var names = new List<PqcGeneralName>();
        while (sequence.HasData)
        {
            names.Add(Read(sequence));
        }

        return names;
    }

    /// <summary>Writes a GeneralNames SEQUENCE.</summary>
    public static void WriteGeneralNames(AsnWriter writer, IEnumerable<PqcGeneralName> names, Asn1Tag? tag = null)
    {
        using (writer.PushSequence(tag))
        {
            foreach (var name in names)
            {
                writer.WriteEncodedValue(name.encoded);
            }
        }
    }

    public void WriteTo(AsnWriter writer) => writer.WriteEncodedValue(encoded);

    private string? otherTypeOid;
    private string? prefix;

    /// <summary>The OpenSSL-style text form, e.g. <c>DNS:example.com</c>.</summary>
    public override string ToString() => (prefix ?? Type switch
    {
        PqcGeneralNameType.OtherName => otherTypeOid == UserPrincipalNameOid ? "UPN" : "otherName",
        PqcGeneralNameType.Rfc822Name => "email",
        PqcGeneralNameType.DnsName => "DNS",
        PqcGeneralNameType.DirectoryName => "dirName",
        PqcGeneralNameType.Uri => "URI",
        PqcGeneralNameType.IPAddress => "IP",
        PqcGeneralNameType.RegisteredId => "RID",
        _ => $"[{(int)Type}]",
    }) + ":" + Value;

    public bool Equals(PqcGeneralName? other) => other is not null && encoded.AsSpan().SequenceEqual(other.encoded);

    public override bool Equals(object? obj) => obj is PqcGeneralName other && Equals(other);

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.AddBytes(encoded);
        return hash.ToHashCode();
    }

    private static PqcGeneralName Create(PqcGeneralNameType type, string value, Action<AsnWriter> write, string? prefix = null)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        write(writer);
        return new PqcGeneralName(type, value, writer.Encode()) { prefix = prefix };
    }

    private static Asn1Tag Context(int value) => new(TagClass.ContextSpecific, value);

    private static IPAddress ParseAddress(string value, string text) =>
        IPAddress.TryParse(value, out var address) && address.AddressFamily is AddressFamily.InterNetwork or AddressFamily.InterNetworkV6
            ? address
            : throw new FormatException($"'{text}' is not an IPv4 or IPv6 address.");

    private static int PrefixLength(byte[] mask)
    {
        int bits = 0;
        foreach (byte b in mask)
        {
            bits += System.Numerics.BitOperations.PopCount(b);
        }

        return bits;
    }

    private static void RequireIA5(string value, string what)
    {
        foreach (char c in value)
        {
            if (c > 0x7F)
            {
                throw new FormatException($"The {what} '{value}' contains non-ASCII characters; write internationalized domain names as IDNA A-labels (xn--…).");
            }
        }
    }
}
