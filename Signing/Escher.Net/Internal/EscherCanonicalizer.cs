using System.Text;

namespace Escher.Net;

/// <summary>Request canonicalization, spec §2.1.</summary>
internal static class EscherCanonicalizer
{
    /// <summary>
    /// Builds the canonical request (§2.1.7). <paramref name="signedHeaders"/> receives the header names that were
    /// actually included: names in <paramref name="headersToSign"/> that the request does not carry are dropped,
    /// as in the reference implementation.
    /// </summary>
    public static string CanonicalizeRequest(
        string method,
        string url,
        IEnumerable<KeyValuePair<string, string>> headers,
        ReadOnlySpan<byte> body,
        IEnumerable<string> headersToSign,
        EscherHashAlgorithm algorithm,
        out string signedHeaders,
        string? excludedQueryKey = null)
    {
        var (rawPath, rawQuery) = SplitUrl(url);

        var query = ParseQuery(rawQuery);
        if (excludedQueryKey is not null)
            query.RemoveAll(p => p.Key == excludedQueryKey);

        var wanted = new HashSet<string>(headersToSign.Select(h => h.Trim().ToLowerInvariant()), StringComparer.Ordinal);
        var canonicalHeaders = NormalizeHeaders(headers).Where(h => wanted.Contains(h.Key)).ToList();
        signedHeaders = string.Join(';', canonicalHeaders.Select(h => h.Key));

        var sb = new StringBuilder(256);
        sb.Append(method.ToUpperInvariant()).Append('\n');
        sb.Append(CanonicalizePath(rawPath)).Append('\n');
        sb.Append(CanonicalizeQuery(query)).Append('\n');
        foreach (var (name, value) in canonicalHeaders)
            sb.Append(name).Append(':').Append(value).Append('\n');
        sb.Append('\n');
        sb.Append(signedHeaders).Append('\n');
        sb.Append(EscherCrypto.HexHash(algorithm, body));
        return sb.ToString();
    }

    public static (string Path, string Query) SplitUrl(string url)
    {
        // A fragment is never sent to a server; treat a stray '#' as data, as the reference implementation does.
        var q = url.IndexOf('?');
        return q < 0 ? (url, "") : (url[..q], url[(q + 1)..]);
    }

    // ---------------------------------------------------------------- path (§2.1.2)

    /// <summary>
    /// Normalizes percent-encoding (unreserved characters decoded, other escapes upper-cased, characters outside the
    /// RFC 3986 path set UTF-8 percent-encoded), removes dot segments and duplicate slashes, and maps "" to "/".
    /// </summary>
    public static string CanonicalizePath(string rawPath)
    {
        if (rawPath.Length == 0)
            return "/";
        return RemoveDotSegments(NormalizePathEncoding(rawPath));
    }

    private static string NormalizePathEncoding(string path)
    {
        var sb = new StringBuilder(path.Length + 8);
        for (var i = 0; i < path.Length; i++)
        {
            var c = path[i];
            if (c == '%' && i + 2 < path.Length && IsHex(path[i + 1]) && IsHex(path[i + 2]))
            {
                var b = (byte)((HexValue(path[i + 1]) << 4) | HexValue(path[i + 2]));
                if (IsUnreserved((char)b))
                    sb.Append((char)b);
                else
                    sb.Append('%').Append(char.ToUpperInvariant(path[i + 1])).Append(char.ToUpperInvariant(path[i + 2]));
                i += 2;
            }
            else if (c != '%' && (IsUnreserved(c) || IsPathReserved(c)))
            {
                sb.Append(c);
            }
            else
            {
                var len = char.IsHighSurrogate(c) && i + 1 < path.Length && char.IsLowSurrogate(path[i + 1]) ? 2 : 1;
                AppendUtf8Escaped(sb, path.AsSpan(i, len));
                i += len - 1;
            }
        }
        return sb.ToString();
    }

    /// <summary>POSIX-style normalization of an absolute path: resolves "." and "..", collapses "//", keeps a trailing slash.</summary>
    private static string RemoveDotSegments(string path)
    {
        var stack = new List<string>();
        foreach (var segment in path.Split('/'))
        {
            switch (segment)
            {
                case "":
                case ".":
                    continue;
                case "..":
                    if (stack.Count > 0)
                        stack.RemoveAt(stack.Count - 1);
                    continue;
                default:
                    stack.Add(segment);
                    break;
            }
        }

        var result = "/" + string.Join('/', stack);
        if (stack.Count > 0 && path.EndsWith('/'))
            result += "/";
        return result;
    }

    // ---------------------------------------------------------------- query (§2.1.3)

    /// <summary>Splits a raw query into decoded name/value pairs ('+' means space, as in form encoding).</summary>
    public static List<KeyValuePair<string, string>> ParseQuery(string rawQuery)
    {
        var result = new List<KeyValuePair<string, string>>();
        if (rawQuery.Length == 0)
            return result;
        foreach (var part in rawQuery.Split('&'))
        {
            if (part.Length == 0)
                continue;
            var eq = part.IndexOf('=');
            var key = eq < 0 ? part : part[..eq];
            var value = eq < 0 ? "" : part[(eq + 1)..];
            result.Add(new(Decode(key), Decode(value)));
        }
        return result;
    }

    /// <summary>Encodes each name and value, joins them with '=', sorts the pairs in ASCII order and joins with '&amp;'.</summary>
    public static string CanonicalizeQuery(IEnumerable<KeyValuePair<string, string>> pairs)
    {
        var encoded = pairs.Select(p => UriEncode(p.Key) + "=" + UriEncode(p.Value)).ToList();
        encoded.Sort(StringComparer.Ordinal);
        return string.Join('&', encoded);
    }

    private static string Decode(string component) => Uri.UnescapeDataString(component.Replace('+', ' '));

    /// <summary>RFC 3986 percent-encoding of everything except unreserved characters, using upper-case hex.</summary>
    public static string UriEncode(string value)
    {
        var sb = new StringBuilder(value.Length + 8);
        for (var i = 0; i < value.Length; i++)
        {
            var c = value[i];
            if (IsUnreserved(c))
            {
                sb.Append(c);
                continue;
            }
            var len = char.IsHighSurrogate(c) && i + 1 < value.Length && char.IsLowSurrogate(value[i + 1]) ? 2 : 1;
            AppendUtf8Escaped(sb, value.AsSpan(i, len));
            i += len - 1;
        }
        return sb.ToString();
    }

    // ---------------------------------------------------------------- headers (§2.1.4)

    /// <summary>Lower-cases names, normalizes values and merges repeated headers with commas, sorted by name.</summary>
    public static SortedDictionary<string, string> NormalizeHeaders(IEnumerable<KeyValuePair<string, string>> headers)
    {
        var result = new SortedDictionary<string, string>(StringComparer.Ordinal);
        foreach (var (rawName, rawValue) in headers)
        {
            var name = rawName.Trim().ToLowerInvariant();
            var value = NormalizeHeaderValue(rawValue);
            result[name] = result.TryGetValue(name, out var existing) ? existing + "," + value : value;
        }
        return result;
    }

    /// <summary>Trims the value and collapses whitespace runs to one space, except between double quotes.</summary>
    public static string NormalizeHeaderValue(string value)
    {
        var trimmed = value.Trim();
        var sb = new StringBuilder(trimmed.Length);
        var insideQuotes = false;
        var pendingSpace = false;
        foreach (var c in trimmed)
        {
            if (c == '"')
            {
                if (pendingSpace) { sb.Append(' '); pendingSpace = false; }
                insideQuotes = !insideQuotes;
                sb.Append(c);
            }
            else if (!insideQuotes && char.IsWhiteSpace(c))
            {
                pendingSpace = true;
            }
            else
            {
                if (pendingSpace) { sb.Append(' '); pendingSpace = false; }
                sb.Append(c);
            }
        }
        return sb.ToString();
    }

    // ---------------------------------------------------------------- helpers

    private static bool IsUnreserved(char c) =>
        c is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9' or '-' or '.' or '_' or '~';

    // RFC 3986 pchar minus unreserved and pct-encoded: sub-delims, ':' and '@', plus the '/' separator.
    private static bool IsPathReserved(char c) =>
        c is '/' or ':' or '@' or '!' or '$' or '&' or '\'' or '(' or ')' or '*' or '+' or ',' or ';' or '=';

    private static bool IsHex(char c) => char.IsAsciiHexDigit(c);

    private static int HexValue(char c) => c switch
    {
        >= '0' and <= '9' => c - '0',
        >= 'a' and <= 'f' => c - 'a' + 10,
        _ => c - 'A' + 10,
    };

    private static void AppendUtf8Escaped(StringBuilder sb, ReadOnlySpan<char> chars)
    {
        Span<byte> buffer = stackalloc byte[8];
        // Lone surrogates become U+FFFD instead of throwing.
        var count = Encoding.UTF8.GetBytes(chars, buffer);
        foreach (var b in buffer[..count])
            sb.Append('%').Append(Convert.ToHexString([b]));
    }
}
