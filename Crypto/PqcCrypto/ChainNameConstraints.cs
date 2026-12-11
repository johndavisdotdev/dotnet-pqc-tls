using System.Formats.Asn1;
using System.Net;
using System.Security.Cryptography.X509Certificates;

namespace PqcCrypto;

/// <summary>The GeneralName CHOICE alternatives of RFC 5280 4.2.1.6, by context-specific tag number.</summary>
internal enum GeneralNameType
{
    OtherName = 0,
    Rfc822Name = 1,
    DnsName = 2,
    X400Address = 3,
    DirectoryName = 4,
    EdiPartyName = 5,
    UniformResourceIdentifier = 6,
    IPAddress = 7,
    RegisteredId = 8,
}

/// <summary>
/// A parsed GeneralName. <see cref="Text"/> is set for rfc822Name, dNSName and uniformResourceIdentifier;
/// <see cref="Bytes"/> holds the DER Name for directoryName, the octets for iPAddress, and the raw encoding otherwise.
/// </summary>
internal sealed record GeneralNameValue(GeneralNameType Type, string? Text, byte[] Bytes)
{
    public static GeneralNameValue FromText(GeneralNameType type, string text) => new(type, text, []);

    public override string ToString() => Type switch
    {
        GeneralNameType.DirectoryName => $"directoryName \"{new X500DistinguishedName(Bytes).Name}\"",
        GeneralNameType.IPAddress when Bytes.Length is 4 or 16 => $"iPAddress {new IPAddress(Bytes)}",
        GeneralNameType.IPAddress => $"iPAddress {Convert.ToHexString(Bytes)}",
        GeneralNameType.Rfc822Name => $"rfc822Name \"{Text}\"",
        GeneralNameType.DnsName => $"dNSName \"{Text}\"",
        GeneralNameType.UniformResourceIdentifier => $"uniformResourceIdentifier \"{Text}\"",
        _ => ChainNameConstraints.TypeName(Type),
    };
}

/// <summary>A decoded nameConstraints extension (RFC 5280 4.2.1.10).</summary>
internal sealed record ParsedNameConstraints(IReadOnlyList<GeneralNameValue>? Permitted, IReadOnlyList<GeneralNameValue> Excluded);

/// <summary>
/// RFC 5280 section 6.1 name-constraints processing: 6.1.3 (b)/(c) checks each certificate's names against the
/// state accumulated from the CA certificates above it, and 6.1.4 (g) folds each CA's nameConstraints extension
/// into that state.
/// </summary>
/// <remarks>
/// <para>
/// Permitted subtrees are intersected across CAs by keeping one "layer" per CA instead of computing the
/// intersection of subtrees explicitly: a name of type T is permitted iff, for every layer that constrains type T, it
/// lies in at least one of that layer's subtrees of type T. This is exactly membership in the RFC's intersected
/// permitted_subtrees (including the case where the intersection is empty). Excluded subtrees are unioned.
/// </para>
/// <para>
/// Supported name forms: dNSName, rfc822Name, iPAddress, uniformResourceIdentifier (host part) and directoryName.
/// Any other form (otherName, x400Address, ediPartyName, registeredID) appearing in a constraint is not evaluated;
/// instead every later certificate that carries a name of that form is rejected with
/// <see cref="X509ChainStatusFlags.HasNotSupportedNameConstraint"/> (conservative: the constraint could not be
/// verified). This is applied whether or not the extension is marked critical.
/// </para>
/// <para>
/// Simplification: directoryName matching compares RDNs by exact DER encoding (no RFC 4518 string preparation, so a
/// constraint only matches names encoded with the same string types and case).
/// </para>
/// </remarks>
internal static class ChainNameConstraints
{
    internal const string NameConstraintsOid = "2.5.29.30";
    internal const string EmailAddressOid = "1.2.840.113549.1.9.1";

    /// <summary>
    /// Runs name-constraints processing over <paramref name="path"/>, ordered from the certificate issued by the
    /// trust anchor (index 0) down to the target certificate (last). The anchor itself is not part of the path.
    /// </summary>
    public static void Process(IReadOnlyList<PqcX509ChainElement> path)
    {
        var state = new NameConstraintsState();
        for (int i = 0; i < path.Count; i++)
        {
            var element = path[i];
            var cert = element.Certificate;
            bool isLeaf = i == path.Count - 1;

            // 6.1.3 (b), (c): self-issued intermediates are exempt; the target certificate is always checked.
            if (!state.IsEmpty && (isLeaf || !cert.IsSelfIssued))
            {
                state.Check(element);
            }

            // 6.1.4 (g): only CA certificates (i < n) contribute constraints.
            if (!isLeaf && cert.GetExtension(NameConstraintsOid) is { } extension)
            {
                if (TryParse(extension.RawData, out var parsed, out string? error))
                {
                    state.Add(parsed);
                }
                else
                {
                    element.Add(X509ChainStatusFlags.InvalidNameConstraints, $"The nameConstraints extension is invalid: {error}");
                }
            }
        }
    }

    internal static string TypeName(GeneralNameType type) => type switch
    {
        GeneralNameType.OtherName => "otherName",
        GeneralNameType.Rfc822Name => "rfc822Name",
        GeneralNameType.DnsName => "dNSName",
        GeneralNameType.X400Address => "x400Address",
        GeneralNameType.DirectoryName => "directoryName",
        GeneralNameType.EdiPartyName => "ediPartyName",
        GeneralNameType.UniformResourceIdentifier => "uniformResourceIdentifier",
        GeneralNameType.IPAddress => "iPAddress",
        GeneralNameType.RegisteredId => "registeredID",
        _ => $"GeneralName [{(int)type}]",
    };

    internal static bool IsSupported(GeneralNameType type) => type is GeneralNameType.Rfc822Name or GeneralNameType.DnsName
        or GeneralNameType.DirectoryName or GeneralNameType.UniformResourceIdentifier or GeneralNameType.IPAddress;

    // ---------------------------------------------------------------- decoding

    /// <summary>Decodes a nameConstraints extension value. Fails on malformed DER, empty constraints, or minimum/maximum.</summary>
    internal static bool TryParse(byte[] extensionValue, out ParsedNameConstraints result, out string? error)
    {
        result = new ParsedNameConstraints(null, []);
        try
        {
            var reader = new AsnReader(extensionValue, AsnEncodingRules.DER);
            var sequence = reader.ReadSequence();
            reader.ThrowIfNotEmpty();

            List<GeneralNameValue>? permitted = null;
            List<GeneralNameValue> excluded = [];
            var permittedTag = new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true);
            var excludedTag = new Asn1Tag(TagClass.ContextSpecific, 1, isConstructed: true);

            if (sequence.HasData && sequence.PeekTag().HasSameClassAndValue(permittedTag))
            {
                permitted = ReadSubtrees(sequence.ReadSequence(permittedTag));
            }

            if (sequence.HasData && sequence.PeekTag().HasSameClassAndValue(excludedTag))
            {
                excluded = ReadSubtrees(sequence.ReadSequence(excludedTag));
            }

            sequence.ThrowIfNotEmpty();
            if (permitted is null && excluded.Count == 0)
            {
                // 4.2.1.10: "Conforming CAs MUST NOT issue certificates where name constraints is an empty sequence."
                error = "neither permittedSubtrees nor excludedSubtrees is present.";
                return false;
            }

            foreach (var name in (permitted ?? []).Concat(excluded))
            {
                if (name.Type == GeneralNameType.IPAddress && name.Bytes.Length is not (8 or 32))
                {
                    error = $"an iPAddress constraint must be 8 or 32 octets (address and mask), not {name.Bytes.Length}.";
                    return false;
                }
            }

            result = new ParsedNameConstraints(permitted, excluded);
            error = null;
            return true;
        }
        catch (AsnContentException e)
        {
            error = e.Message;
            return false;
        }
    }

    private static List<GeneralNameValue> ReadSubtrees(AsnReader subtrees)
    {
        var result = new List<GeneralNameValue>();
        while (subtrees.HasData)
        {
            var subtree = subtrees.ReadSequence();
            result.Add(ReadGeneralName(subtree));

            // 4.2.1.10: "minimum MUST be zero, and maximum MUST be absent." A DER encoder omits minimum (DEFAULT 0);
            // an explicit zero is tolerated.
            var minimumTag = new Asn1Tag(TagClass.ContextSpecific, 0);
            if (subtree.HasData && subtree.PeekTag().HasSameClassAndValue(minimumTag) && !subtree.ReadInteger(minimumTag).IsZero)
            {
                throw new AsnContentException("a GeneralSubtree has a non-zero minimum.");
            }

            if (subtree.HasData && subtree.PeekTag().HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 1)))
            {
                throw new AsnContentException("a GeneralSubtree has a maximum.");
            }

            subtree.ThrowIfNotEmpty();
        }

        if (result.Count == 0)
        {
            throw new AsnContentException("GeneralSubtrees must not be empty.");
        }

        return result;
    }

    /// <summary>Reads one GeneralName (RFC 5280 4.2.1.6) from <paramref name="reader"/>.</summary>
    internal static GeneralNameValue ReadGeneralName(AsnReader reader)
    {
        var tag = reader.PeekTag();
        if (tag.TagClass != TagClass.ContextSpecific || tag.TagValue > (int)GeneralNameType.RegisteredId)
        {
            throw new AsnContentException($"Unexpected GeneralName tag {tag}.");
        }

        var type = (GeneralNameType)tag.TagValue;
        var implicitTag = new Asn1Tag(TagClass.ContextSpecific, tag.TagValue);
        switch (type)
        {
            case GeneralNameType.Rfc822Name:
            case GeneralNameType.DnsName:
            case GeneralNameType.UniformResourceIdentifier:
                return GeneralNameValue.FromText(type, reader.ReadCharacterString(UniversalTagNumber.IA5String, implicitTag));
            case GeneralNameType.IPAddress:
                return new GeneralNameValue(type, null, reader.ReadOctetString(implicitTag));
            case GeneralNameType.DirectoryName:
                // Name is a CHOICE, so [4] is an explicit tag around the RDNSequence.
                var wrapper = reader.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 4, isConstructed: true));
                byte[] name = wrapper.ReadEncodedValue().ToArray();
                wrapper.ThrowIfNotEmpty();
                _ = ReadRdns(name); // validate the structure
                return new GeneralNameValue(type, null, name);
            default:
                // otherName, x400Address, ediPartyName, registeredID: kept raw, never matched.
                return new GeneralNameValue(type, null, reader.ReadEncodedValue().ToArray());
        }
    }

    /// <summary>Splits a DER Name into the DER encodings of its RDNs (SETs), most significant first.</summary>
    internal static List<byte[]> ReadRdns(ReadOnlySpan<byte> nameDer)
    {
        var reader = new AsnReader(nameDer.ToArray(), AsnEncodingRules.DER);
        var sequence = reader.ReadSequence();
        reader.ThrowIfNotEmpty();
        var rdns = new List<byte[]>();
        while (sequence.HasData)
        {
            if (!sequence.PeekTag().HasSameClassAndValue(Asn1Tag.SetOf))
            {
                throw new AsnContentException("An RDN must be a SET.");
            }

            rdns.Add(sequence.ReadEncodedValue().ToArray());
        }

        return rdns;
    }

    /// <summary>The emailAddress (PKCS #9) attribute values in a DER Name.</summary>
    internal static List<string> ReadEmailAddresses(ReadOnlySpan<byte> nameDer)
    {
        var result = new List<string>();
        foreach (byte[] rdn in ReadRdns(nameDer))
        {
            var set = new AsnReader(rdn, AsnEncodingRules.DER).ReadSetOf();
            while (set.HasData)
            {
                var attribute = set.ReadSequence();
                string type = attribute.ReadObjectIdentifier();
                var valueTag = attribute.PeekTag();
                if (type == EmailAddressOid && valueTag.TagClass == TagClass.Universal
                    && (UniversalTagNumber)valueTag.TagValue is UniversalTagNumber.IA5String or UniversalTagNumber.UTF8String or UniversalTagNumber.PrintableString)
                {
                    result.Add(attribute.ReadCharacterString((UniversalTagNumber)valueTag.TagValue));
                }
                else
                {
                    attribute.ReadEncodedValue();
                }

                attribute.ThrowIfNotEmpty();
            }
        }

        return result;
    }

    /// <summary>The GeneralNames of a subjectAltName extension value.</summary>
    internal static List<GeneralNameValue> ReadGeneralNames(byte[] extensionValue)
    {
        var reader = new AsnReader(extensionValue, AsnEncodingRules.DER);
        var sequence = reader.ReadSequence();
        reader.ThrowIfNotEmpty();
        var names = new List<GeneralNameValue>();
        while (sequence.HasData)
        {
            names.Add(ReadGeneralName(sequence));
        }

        return names;
    }

    // ---------------------------------------------------------------- matching

    /// <summary>
    /// True if <paramref name="name"/> lies within the subtree <paramref name="constraint"/> of the same type. For a
    /// URI, <paramref name="name"/> must already be reduced to its host (see <see cref="TryGetUriHost"/>).
    /// </summary>
    internal static bool Matches(GeneralNameValue constraint, GeneralNameValue name) => constraint.Type switch
    {
        GeneralNameType.DnsName => DnsMatches(constraint.Text!, name.Text!),
        GeneralNameType.Rfc822Name => Rfc822Matches(constraint.Text!, name.Text!),
        GeneralNameType.UniformResourceIdentifier => UriHostMatches(constraint.Text!, name.Text!),
        GeneralNameType.IPAddress => IPAddressMatches(constraint.Bytes, name.Bytes),
        GeneralNameType.DirectoryName => DirectoryNameMatches(constraint.Bytes, name.Bytes),
        _ => false,
    };

    /// <summary>
    /// dNSName: case-insensitive. "example.com" matches example.com and any subdomain; ".example.com" (leading dot,
    /// common in practice) matches subdomains only; an empty constraint matches every name.
    /// </summary>
    internal static bool DnsMatches(string constraint, string name)
    {
        if (constraint.Length == 0)
        {
            return true;
        }

        if (constraint[0] == '.')
        {
            return name.Length > constraint.Length && name.EndsWith(constraint, StringComparison.OrdinalIgnoreCase);
        }

        return name.Equals(constraint, StringComparison.OrdinalIgnoreCase)
            || (name.Length > constraint.Length
                && name.EndsWith(constraint, StringComparison.OrdinalIgnoreCase)
                && name[name.Length - constraint.Length - 1] == '.');
    }

    /// <summary>
    /// rfc822Name per 4.2.1.10: a constraint with '@' is a full mailbox; ".domain" matches mailboxes at any subdomain;
    /// otherwise it names a host and matches every mailbox at exactly that host. Hosts compare case-insensitively,
    /// local parts exactly.
    /// </summary>
    internal static bool Rfc822Matches(string constraint, string name)
    {
        int at = name.LastIndexOf('@');
        if (at <= 0 || at == name.Length - 1)
        {
            return false; // not a mailbox: never within any subtree
        }

        string host = name[(at + 1)..];
        int constraintAt = constraint.LastIndexOf('@');
        if (constraintAt >= 0)
        {
            return string.Equals(name[..at], constraint[..constraintAt], StringComparison.Ordinal)
                && host.Equals(constraint[(constraintAt + 1)..], StringComparison.OrdinalIgnoreCase);
        }

        if (constraint.StartsWith('.'))
        {
            return host.Length > constraint.Length && host.EndsWith(constraint, StringComparison.OrdinalIgnoreCase);
        }

        return host.Equals(constraint, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// uniformResourceIdentifier per 4.2.1.10, applied to the URI's host: ".example.com" matches any host in that
    /// domain (not example.com itself); "example.com" matches exactly that host.
    /// </summary>
    internal static bool UriHostMatches(string constraint, string host)
    {
        if (constraint.StartsWith('.'))
        {
            return host.Length > constraint.Length && host.EndsWith(constraint, StringComparison.OrdinalIgnoreCase);
        }

        return host.Equals(constraint, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// The host of an absolute URI with an authority whose host is a domain name. 4.2.1.10 requires rejecting the
    /// certificate otherwise (no authority, or an IP literal host) when URI constraints apply.
    /// </summary>
    internal static bool TryGetUriHost(string uri, out string host)
    {
        host = "";
        if (!Uri.TryCreate(uri, UriKind.Absolute, out var parsed) || parsed.HostNameType != UriHostNameType.Dns || parsed.Host.Length == 0)
        {
            return false;
        }

        host = parsed.IdnHost.TrimEnd('.');
        return host.Length > 0;
    }

    /// <summary>iPAddress: the constraint is address followed by mask; matches iff (ip &amp; mask) == (base &amp; mask).</summary>
    internal static bool IPAddressMatches(ReadOnlySpan<byte> constraint, ReadOnlySpan<byte> address)
    {
        if (constraint.Length != 2 * address.Length || address.Length is not (4 or 16))
        {
            return false; // an IPv4 address never matches an IPv6 constraint and vice versa
        }

        var baseAddress = constraint[..address.Length];
        var mask = constraint[address.Length..];
        for (int i = 0; i < address.Length; i++)
        {
            if ((address[i] & mask[i]) != (baseAddress[i] & mask[i]))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>directoryName: the constraint's RDN sequence is a prefix of the name's (RDNs compared as DER).</summary>
    internal static bool DirectoryNameMatches(byte[] constraint, byte[] name)
    {
        var constraintRdns = ReadRdns(constraint);
        var nameRdns = ReadRdns(name);
        if (constraintRdns.Count > nameRdns.Count)
        {
            return false;
        }

        for (int i = 0; i < constraintRdns.Count; i++)
        {
            if (!constraintRdns[i].AsSpan().SequenceEqual(nameRdns[i]))
            {
                return false;
            }
        }

        return true;
    }

    // ---------------------------------------------------------------- state

    /// <summary>permitted_subtrees and excluded_subtrees of RFC 5280 6.1.2 (h) and (i), plus unsupported forms.</summary>
    private sealed class NameConstraintsState
    {
        // One entry per CA that had permittedSubtrees; each holds that CA's supported permitted subtrees by type.
        private readonly List<ILookup<GeneralNameType, GeneralNameValue>> permittedLayers = [];
        private readonly List<GeneralNameValue> excluded = [];
        private readonly HashSet<GeneralNameType> unsupportedTypes = [];

        public bool IsEmpty => permittedLayers.Count == 0 && excluded.Count == 0 && unsupportedTypes.Count == 0;

        public void Add(ParsedNameConstraints constraints)
        {
            foreach (var name in (constraints.Permitted ?? []).Concat(constraints.Excluded).Where(n => !IsSupported(n.Type)))
            {
                unsupportedTypes.Add(name.Type);
            }

            if (constraints.Permitted is { } permitted)
            {
                permittedLayers.Add(permitted.Where(n => IsSupported(n.Type)).ToLookup(n => n.Type));
            }

            excluded.AddRange(constraints.Excluded.Where(n => IsSupported(n.Type)));
        }

        private bool Constrains(GeneralNameType type) =>
            unsupportedTypes.Contains(type) || excluded.Any(n => n.Type == type) || permittedLayers.Any(l => l.Contains(type));

        /// <summary>6.1.3 (b) and (c) for one certificate.</summary>
        public void Check(PqcX509ChainElement element)
        {
            var cert = element.Certificate;
            List<GeneralNameValue> names;
            try
            {
                names = CollectNames(cert);
            }
            catch (AsnContentException e)
            {
                element.Add(X509ChainStatusFlags.InvalidExtension, $"The subject name or subjectAltName cannot be decoded to check name constraints: {e.Message}");
                return;
            }

            foreach (var original in names)
            {
                if (!Constrains(original.Type))
                {
                    continue;
                }

                if (unsupportedTypes.Contains(original.Type))
                {
                    element.Add(X509ChainStatusFlags.HasNotSupportedNameConstraint,
                        $"The certificate has a {TypeName(original.Type)} name, a name form an issuer constrains but this validator cannot check.");
                    continue;
                }

                // URIs are compared by host (4.2.1.10).
                var name = original;
                if (original.Type == GeneralNameType.UniformResourceIdentifier)
                {
                    if (!TryGetUriHost(original.Text!, out string host))
                    {
                        element.Add(X509ChainStatusFlags.HasNotSupportedNameConstraint,
                            $"The {original} has no domain-name host, so URI name constraints cannot be applied to it.");
                        continue;
                    }

                    name = GeneralNameValue.FromText(original.Type, host);
                }

                if (excluded.FirstOrDefault(c => c.Type == name.Type && Matches(c, name)) is { } exclusion)
                {
                    element.Add(X509ChainStatusFlags.HasExcludedNameConstraint, $"The {original} is within the excluded subtree {exclusion}.");
                }

                foreach (var layer in permittedLayers.Where(l => l.Contains(name.Type)))
                {
                    if (!layer[name.Type].Any(c => Matches(c, name)))
                    {
                        string allowed = string.Join(", ", layer[name.Type]);
                        element.Add(X509ChainStatusFlags.HasNotPermittedNameConstraint, $"The {original} is not within the permitted subtrees ({allowed}).");
                        break;
                    }
                }
            }
        }

        /// <summary>The subject DN, the SAN entries, and subject emailAddress values when the SAN has no rfc822Name.</summary>
        private static List<GeneralNameValue> CollectNames(PqcX509Certificate cert)
        {
            var names = new List<GeneralNameValue>();
            byte[] subject = cert.SubjectName.RawData;
            if (ReadRdns(subject).Count > 0)
            {
                names.Add(new GeneralNameValue(GeneralNameType.DirectoryName, null, subject));
            }

            if (cert.GetExtension(PqcAlgorithms.SubjectAltName) is { } san)
            {
                names.AddRange(ReadGeneralNames(san.RawData));
            }

            if (!names.Any(n => n.Type == GeneralNameType.Rfc822Name))
            {
                names.AddRange(ReadEmailAddresses(subject).Select(e => GeneralNameValue.FromText(GeneralNameType.Rfc822Name, e)));
            }

            return names;
        }
    }
}
