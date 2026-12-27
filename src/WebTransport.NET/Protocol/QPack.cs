using System.Text;

namespace WebTransport.Protocol;

// RFC 9204. We advertise zero dynamic table capacity and only expose the fields
// used for routing and admission. Other valid static fields are consumed and skipped.
internal static class QPack
{
    private static readonly UTF8Encoding Utf8 = new(false, true);

    private static int Number(ref ReadOnlySpan<byte> source, int prefix)
    {
        if (source.IsEmpty) throw new InvalidDataException("Missing prefix");
        int mask = (1 << prefix) - 1;
        int n = source[0] & mask;
        source = source[1..];
        if (n != mask) return n;
        for (int shift = 0; shift <= 21 && !source.IsEmpty; shift += 7)
        {
            int b = source[0];
            source = source[1..];
            n += (b & 127) << shift;
            if (b < 128) return n;
        }
        throw new InvalidDataException("Invalid prefixed integer");
    }

    private static string Literal(ref ReadOnlySpan<byte> source, int prefix)
    {
        bool huffman = !source.IsEmpty && (source[0] & (1 << prefix)) != 0;
        int length = Number(ref source, prefix);
        if (length > source.Length) throw new InvalidDataException("Truncated literal");
        var encoded = source[..length];
        source = source[length..];
        if (!huffman) return Utf8.GetString(encoded);
        byte[] decoded = new byte[Math.Max(1, length * 2)];
        return Utf8.GetString(decoded, 0, Huffman.Decode(encoded, ref decoded));
    }

    private static (string Name, string Value) Field(int id) => id switch
    {
        0 => (":authority", ""), 1 => (":path", "/"),
        15 => (":method", "CONNECT"), >= 16 and <= 21 => (":method", ""),
        22 => (":scheme", "http"), 23 => (":scheme", "https"),
        >= 24 and <= 28 or >= 63 and <= 71 => (":status", ""),
        90 => ("origin", ""),
        >= 0 and <= 98 => ("-", ""),
        _ => throw new InvalidDataException("Invalid static table index")
    };

    internal static Dictionary<string, string> Decode(ReadOnlySpan<byte> block)
    {
        if (Number(ref block, 8) != 0 || Number(ref block, 7) != 0)
            throw new InvalidDataException("Dynamic QPACK is disabled");
        Dictionary<string, string> result = new(StringComparer.Ordinal);
        int budget = Wire.MaxFrame;
        bool regular = false;
        while (!block.IsEmpty)
        {
            string name, value;
            byte first = block[0];
            if ((first & 0xc0) == 0xc0)
                (name, value) = Field(Number(ref block, 6));
            else if ((first & 0xd0) == 0x50)
            {
                name = Field(Number(ref block, 4)).Name;
                value = Literal(ref block, 7);
            }
            else if ((first & 0xe0) == 0x20)
            {
                name = Literal(ref block, 3);
                value = Literal(ref block, 7);
            }
            else throw new InvalidDataException("Unexpected dynamic QPACK reference");

            budget -= 32 + Utf8.GetByteCount(name) + Utf8.GetByteCount(value);
            if (budget < 0 || name.Length == 0 || name.Any(c => c <= ' ' || c >= 127 || char.IsAsciiLetterUpper(c))
                || value.AsSpan().IndexOfAny('\r','\n','\0') >= 0)
                throw new InvalidDataException("Invalid header");
            if (name[0] == ':')
            {
                if (regular || name is not (":authority" or ":method" or ":scheme" or ":protocol" or ":path"))
                    throw new InvalidDataException("Invalid pseudo-header");
            }
            else regular = true;
            if ((name[0] == ':' || name == "origin") && !result.TryAdd(name, value))
                throw new InvalidDataException("Duplicate routing header");
        }
        return result;
    }

    internal static byte[] Response(int status, bool draft02 = false)
    {
        // Indexed static entries 25, 27, 67 and 68. No dynamic references.
        byte[] fields = status switch
        {
            200 => [0, 0, 0xd9],
            404 => [0, 0, 0xdb],
            403 => [0, 0, 0xff, 5],
            _ => [0, 0, 0xff, 4]
        };
        if (status == 200 && draft02)
        {
            ReadOnlySpan<byte> name = "sec-webtransport-http3-draft"u8;
            fields = [..fields, 0x27, (byte)(name.Length - 7), ..name, 7, .."draft02"u8];
        }
        return Wire.Frame(Wire.Headers, fields);
    }
}
