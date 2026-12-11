using System.Buffers.Binary;
using System.Text;

namespace PqcTls.Native;

/// <summary>
/// The blob encoding of libpqctls: fields, each a little-endian uint32 length followed by its bytes. Headers and
/// connection facts are (name, value) pairs of fields.
/// </summary>
public static class Blob
{
    public static byte[] Encode(IEnumerable<ReadOnlyMemory<byte>> fields)
    {
        var buffer = new MemoryStream();
        Span<byte> length = stackalloc byte[4];
        foreach (var field in fields)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(length, (uint)field.Length);
            buffer.Write(length);
            buffer.Write(field.Span);
        }
        return buffer.ToArray();
    }

    public static List<byte[]> Decode(ReadOnlySpan<byte> data)
    {
        var fields = new List<byte[]>();
        while (!data.IsEmpty)
        {
            if (data.Length < 4)
            {
                throw new FormatException("Malformed blob.");
            }
            int length = checked((int)BinaryPrimitives.ReadUInt32LittleEndian(data));
            data = data[4..];
            if (data.Length < length)
            {
                throw new FormatException("Malformed blob.");
            }
            fields.Add(data[..length].ToArray());
            data = data[length..];
        }
        return fields;
    }

    /// <summary>Encodes headers; a name with several values becomes several fields of that name.</summary>
    public static byte[] EncodeHeaders(IEnumerable<KeyValuePair<string, string[]>>? headers)
    {
        if (headers is null)
        {
            return [];
        }
        var fields = new List<ReadOnlyMemory<byte>>();
        foreach (var (name, values) in headers)
        {
            var encodedName = Encoding.ASCII.GetBytes(name);
            foreach (var value in values)
            {
                fields.Add(encodedName);
                fields.Add(Encoding.Latin1.GetBytes(value));
            }
        }
        return Encode(fields);
    }

    /// <summary>Decodes headers into a case-insensitive dictionary, in order, grouping repeated names.</summary>
    public static Dictionary<string, string[]> DecodeHeaders(ReadOnlySpan<byte> data) => GroupHeaders(DecodePairs(data));

    /// <summary>Groups header pairs into a case-insensitive dictionary, in order.</summary>
    public static Dictionary<string, string[]> GroupHeaders(IEnumerable<(string Name, byte[] Value)> pairs)
    {
        var grouped = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        foreach (var (name, value) in pairs)
        {
            if (!grouped.TryGetValue(name, out var list))
            {
                grouped[name] = list = [];
            }
            list.Add(Encoding.Latin1.GetString(value));
        }
        return grouped.ToDictionary(p => p.Key, p => p.Value.ToArray(), StringComparer.OrdinalIgnoreCase);
    }

    public static IEnumerable<(string Name, byte[] Value)> DecodePairs(ReadOnlySpan<byte> data)
    {
        var fields = Decode(data);
        if (fields.Count % 2 != 0)
        {
            throw new FormatException("Malformed pair blob.");
        }
        var pairs = new List<(string, byte[])>(fields.Count / 2);
        for (int i = 0; i < fields.Count; i += 2)
        {
            pairs.Add((Encoding.ASCII.GetString(fields[i]), fields[i + 1]));
        }
        return pairs;
    }
}
