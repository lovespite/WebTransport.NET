using WebTransport.Protocol;

int checks = 0;
void Check(bool result)
{
    if (!result) throw new Exception($"Check {checks + 1} failed");
    checks++;
}

void Reject(Action action)
{
    try { action(); }
    catch (InvalidDataException) { checks++; return; }
    throw new Exception("Expected rejection");
}

ulong[] numbers = [0, 63, 64, 16383, 16384, 1073741823, 1073741824, (1UL << 62) - 1];
foreach (ulong n in numbers)
{
    var encoded = Wire.Integers(n);
    for (int end = 0; end < encoded.Length; end++)
    {
        ReadOnlySpan<byte> part = encoded.AsSpan(0, end);
        Check(!Wire.Read(ref part, out _) && part.Length == end);
    }
    ReadOnlySpan<byte> whole = encoded;
    Check(Wire.Read(ref whole, out var v) && v == n && whole.IsEmpty);
}
Check(Convert.ToHexString(Wire.Integers(63, 64, 16383, 16384)) == "3F40407FFF80004000");
byte[] header = Wire.Frame(Wire.Headers, new byte[129]);
for (int end = 0; end < header.Length; end++)
{
    ReadOnlySpan<byte> part = header.AsSpan(0, end);
    Check(!Wire.ReadFrame(ref part, out _, out _) && part.Length == end);
}
ReadOnlySpan<byte> frames = [..header, ..header];
for (int i = 0; i < 2; i++)
    Check(Wire.ReadFrame(ref frames, out var t, out var b) && t == 1 && b.Length == 129);
Check(frames.IsEmpty);
ReadOnlySpan<byte> control = Wire.ServerControl.AsSpan(1);
Check(Wire.ReadFrame(ref control, out var type, out var settings) && type == Wire.Settings);
var map = Wire.SettingsMap(settings);
Check(map[8] == 1 && map[Wire.H3Datagram] == 1 && map[Wire.Draft07] == 8);
Reject(() => Wire.SettingsMap([8, 1, 8, 1]));
Reject(() => Wire.SettingsMap([8]));
Reject(() => Wire.SettingsMap([2, 0]));
Reject(() =>
{
    ReadOnlySpan<byte> bytes = Wire.Integers(Wire.Data, Wire.MaxFrame + 1);
    Wire.ReadFrame(ref bytes, out _, out _);
});

foreach (ulong quarter in new ulong[] { 0, 1, 64, 16384, (1UL << 60) - 1 })
{
    ReadOnlySpan<byte> packet = [..Wire.Integers(quarter), 0, 255, 1];
    Check(Wire.ReadDatagram(ref packet, out var id) && id == quarter * 4);
    Check(packet.SequenceEqual((ReadOnlySpan<byte>)[0, 255, 1]));
}
ReadOnlySpan<byte> badPacket = Wire.Integers(1UL << 60);
Check(!Wire.ReadDatagram(ref badPacket, out _));
badPacket = [0x40];
Check(!Wire.ReadDatagram(ref badPacket, out _));

// Static name references and the RFC 7541 Huffman example for www.example.com.
byte[] connect = [0, 0, 0xcf, 0xd7, 0x50, 0x8c, ..Convert.FromHexString("F1E3C2E5F23A6BA0AB90F4FF"),
    0x51, 6, .."/v1/wt"u8, 0x27, 2, ..":protocol"u8, 12, .."webtransport"u8,
    0x5f, 75, 19, .."https://example.com"u8];
var fields = QPack.Decode(connect);
var target = new Uri("https://www.example.com/v1/wt");
var origin = new Uri("https://example.com");
Check(Routing.Status(fields, target, origin) == 200);
Check(Routing.Status(fields, new Uri("https://example.com/v1/wt"), origin) == 404);
Check(Routing.Status(fields, new Uri("https://www.example.com/"), origin) == 404);
Check(Routing.Status(fields, target, new Uri("https://example.com:444")) == 403);
fields.Remove("origin");
Check(Routing.Status(fields, target, origin) == 403);
fields[":method"] = "GET";
Check(Routing.Status(fields, target, origin) == 400);
Reject(() => QPack.Decode([..connect, 0x5f, 75, 0]));
Reject(() => QPack.Decode([0, 0, 0xcf, 0xcf]));
Reject(() => QPack.Decode([0, 0, 0x80]));
Reject(() => QPack.Decode([1, 0]));
Reject(() => QPack.Decode([0, 0, 0x50, 0x81, 0xff]));
Reject(() => QPack.Decode([0, 0, 0x50, 5, 1]));
Check(QPack.Response(200).SequenceEqual((byte[])[1, 3, 0, 0, 0xd9]));
Console.WriteLine($"PASS {checks} protocol checks");
