using System.Threading.Channels;
using WebTransport.Interop;
using WebTransport.Protocol;

namespace WebTransport;

/// <summary>Stream IDs are scoped to a connection. Use the session instance as the application key.</summary>
public sealed class WebTransportSession
{
    private readonly Peer _peer;
    private readonly H3Stream _request;
    private readonly byte[] _prefix;
    private readonly Channel<ReadOnlyMemory<byte>> _packets = Channel.CreateBounded<ReadOnlyMemory<byte>>(128);
    private readonly Channel<StreamChunk> _streams = Channel.CreateBounded<StreamChunk>(128);
    private int _closed;

    internal WebTransportSession(Peer peer, H3Stream request)
    {
        _peer = peer;
        _request = request;
        _prefix = Wire.Integers(Id / 4);
    }

    public ulong Id => _request.Id;
    public bool IsClosed => Volatile.Read(ref _closed) != 0;
    public int MaxDatagramSize => IsClosed ? 0 : Math.Max(0, _peer.MaxSendLength - _prefix.Length);
    public ChannelReader<ReadOnlyMemory<byte>> Datagrams => _packets.Reader;
    public ChannelReader<StreamChunk> Streams => _streams.Reader;

    /// <summary>Copies the payload. True indicates local queue admission only.</summary>
    public bool TrySendDatagram(ReadOnlySpan<byte> payload) =>
        !IsClosed && _peer.SendDatagram(_prefix, payload);

    internal void Deliver(ReadOnlySpan<byte> data) => _packets.Writer.TryWrite(data.ToArray());

    internal bool Deliver(WebTransportStream stream, ReadOnlySpan<byte> data, bool fin) =>
        _streams.Writer.TryWrite(new(stream, data.ToArray(), fin));

    internal void Complete()
    {
        if (Interlocked.Exchange(ref _closed, 1) != 0) return;
        _packets.Writer.TryComplete();
        _streams.Writer.TryComplete();
    }

    public void Close()
    {
        Complete();
        _request.Finish();
    }
}

/// <summary>Owned bytes in stream order. A final empty chunk signals peer FIN.</summary>
public readonly record struct StreamChunk(WebTransportStream Stream, ReadOnlyMemory<byte> Data, bool Fin);

public sealed class WebTransportStream
{
    private readonly H3Stream _stream;
    internal WebTransportStream(H3Stream stream) => _stream = stream;
    public ulong Id => _stream.Id;
    public bool CanWrite => (Id & 2) == 0;

    /// <summary>Queue at most 64 KiB per call. Check the return value for shutdown or backpressure.</summary>
    public bool TryWrite(ReadOnlySpan<byte> payload, bool finish = false) =>
        CanWrite && _stream.Write(payload, finish);

    public void Abort() => _stream.Abort();
}
