using System.Buffers.Binary;

namespace WebTransport.Protocol;

// All reads are transactional: a fragmented prefix leaves the caller's cursor unchanged.
internal static class Wire
{
    internal const int MaxFrame = 16 * 1024;
    internal const ulong Settings = 4, Headers = 1, Data = 0, Bidi = 0x41, Uni = 0x54;
    internal const ulong H3Datagram = 0x33, Draft02 = 0x2b603742, Draft07 = 0xc671706a;
    internal static readonly byte[] ServerControl = Join([0], Frame(Settings,
        Integers(8, 1, H3Datagram, 1, Draft02, 1, Draft07, 8, 6, MaxFrame)));

    internal static byte[] Join(ReadOnlySpan<byte> first, ReadOnlySpan<byte> second)
    {
        byte[] result = new byte[first.Length + second.Length];
        first.CopyTo(result);
        second.CopyTo(result.AsSpan(first.Length));
        return result;
    }

    internal static byte[] Integers(params ReadOnlySpan<ulong> values)
    {
        List<byte> result = [];
        Span<byte> temp = stackalloc byte[8];
        foreach (ulong value in values)
        {
            if (value >= 1UL << 62) throw new ArgumentOutOfRangeException(nameof(values));
            int n = value < 64 ? 1 : value < 16384 ? 2 : value < (1UL << 30) ? 4 : 8;
            BinaryPrimitives.WriteUInt64BigEndian(temp, value);
            temp[8 - n] |= (byte)(n switch { 1 => 0, 2 => 64, 4 => 128, _ => 192 });
            result.AddRange(temp[(8 - n)..]);
        }
        return result.ToArray();
    }

    internal static bool Read(ref ReadOnlySpan<byte> input, out ulong value)
    {
        value = 0;
        if (input.IsEmpty) return false;
        int size = 1 << (input[0] >> 6);
        if (input.Length < size) return false;
        value = (ulong)(input[0] & 63);
        for (int i = 1; i < size; i++) value = (value << 8) | input[i];
        input = input[size..];
        return true;
    }

    internal static byte[] Frame(ulong kind, ReadOnlySpan<byte> bytes)
        => Join(Integers(kind, (ulong)bytes.Length), bytes);

    internal static bool ReadFrame(ref ReadOnlySpan<byte> input, out ulong type, out ReadOnlySpan<byte> body)
    {
        var rest = input;
        body = default;
        if (!Read(ref rest, out type) || !Read(ref rest, out ulong length)) return false;
        if (length > MaxFrame) throw new InvalidDataException("HTTP/3 frame exceeds limit");
        if ((ulong)rest.Length < length) return false;
        body = rest[..(int)length];
        input = rest[(int)length..];
        return true;
    }

    internal static bool ReadDatagram(ref ReadOnlySpan<byte> bytes, out ulong sessionId)
    {
        var rest = bytes;
        sessionId = 0;
        if (!Read(ref rest, out var quarter) || quarter >= 1UL << 60) return false;
        sessionId = quarter * 4;
        bytes = rest;
        return true;
    }

    internal static Dictionary<ulong, ulong> SettingsMap(ReadOnlySpan<byte> data)
    {
        Dictionary<ulong, ulong> values = [];
        while (!data.IsEmpty)
        {
            if (!Read(ref data, out var id) || !Read(ref data, out var value) ||
                id is 2 or 3 or 4 or 5 || !values.TryAdd(id, value))
                throw new InvalidDataException("Malformed or duplicate HTTP/3 setting");
        }
        return values;
    }
}
