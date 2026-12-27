using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Microsoft.Quic;
using WebTransport.Protocol;

namespace WebTransport.Interop;

internal unsafe sealed class H3Stream(Peer peer)
{
    private enum Kind { Prefix, Control, QPack, Skip, Request, WebTransport }
    private Kind _kind;
    private readonly object _gate = new();
    private QUIC_HANDLE* _handle;
    private bool _finished, _receivedSettings, _decoder;
    private byte[] _buffer = [];
    private int _length;
    private byte[] _capsules = [];
    private WebTransportStream? _application;
    internal WebTransportSession? Session;
    internal Dictionary<string, string>? Headers;
    internal ulong Id { get; private set; }

    internal static void Control(Peer peer, QUIC_HANDLE* connection, ReadOnlySpan<byte> data)
    {
        var stream = new H3Stream(peer) { _kind = Kind.Skip };
        void* context = Native.Pin(stream);
        QUIC_HANDLE* handle;
        int result = peer.Api->StreamOpen(connection, QUIC_STREAM_OPEN_FLAGS.UNIDIRECTIONAL,
            &Callback, context, &handle);
        if (MsQuic.StatusFailed(result))
        {
            Native.Release(context);
            throw new MsQuicException(result, "Open critical stream");
        }
        stream._handle = handle;
        if (!stream.Send(data, false, QUIC_SEND_FLAGS.START))
        {
            peer.Api->StreamClose(handle);
            Native.Release(context);
            throw new IOException("Start critical stream");
        }
    }

    internal static void Accept(Peer peer, QUIC_HANDLE* handle)
    {
        var stream = new H3Stream(peer) { _handle = handle };
        peer.Api->SetStreamCallback(handle, &Callback, Native.Pin(stream));
        uint length = sizeof(ulong);
        ulong id;
        MsQuic.ThrowIfFailure(peer.Api->GetParam(handle, MsQuic.QUIC_PARAM_STREAM_ID, &length, &id), "Stream ID");
        stream.Id = id;
    }

    internal bool Write(ReadOnlySpan<byte> data, bool fin) => Session is { IsClosed: false } && Send(data, fin);

    internal bool Send(ReadOnlySpan<byte> data, bool fin, QUIC_SEND_FLAGS flags = 0)
    {
        lock (_gate)
        {
            if (_finished || _handle == null) return false;
            if (data.IsEmpty) return !fin || Finish();
            var buffer = peer.Buffers.Rent([], data);
            if (buffer == null) return false;
            if (fin) flags |= QUIC_SEND_FLAGS.FIN;
            if (MsQuic.StatusFailed(peer.Api->StreamSend(_handle, buffer, 1, flags, buffer)))
            {
                peer.Buffers.Return(buffer);
                return false;
            }
            _finished = fin;
            return true;
        }
    }

    internal bool Finish()
    {
        lock (_gate)
        {
            if (_finished || _handle == null) return false;
            _finished = true;
            return MsQuic.StatusSucceeded(peer.Api->StreamShutdown(_handle, QUIC_STREAM_SHUTDOWN_FLAGS.GRACEFUL, 0));
        }
    }

    internal void Abort()
    {
        lock (_gate)
        {
            _finished = true;
            if (_handle != null) peer.Api->StreamShutdown(_handle, QUIC_STREAM_SHUTDOWN_FLAGS.ABORT, 0x10c);
        }
    }

    private void Receive(ReadOnlySpan<byte> data)
    {
        while (!data.IsEmpty)
        {
            if (_kind == Kind.Skip) return;
            if (_kind == Kind.WebTransport) { Deliver(data); return; }
            int take = Math.Min(Wire.MaxFrame + 16 - _length, data.Length);
            if (take == 0) throw new InvalidDataException("Prefix limit exceeded");
            if (_buffer.Length < _length + take) Array.Resize(ref _buffer, Math.Max(128, _length + take));
            data[..take].CopyTo(_buffer.AsSpan(_length));
            _length += take;
            data = data[take..];
            ReadOnlySpan<byte> cursor = _buffer.AsSpan(0, _length);
            while (!cursor.IsEmpty && Consume(ref cursor)) { }
            _length = cursor.Length;
            cursor.CopyTo(_buffer);
            if (_kind is Kind.WebTransport or Kind.Skip || (_length == 0 && _buffer.Length > 1024)) _buffer = [];
        }
    }

    private bool Consume(ref ReadOnlySpan<byte> bytes)
    {
        if (_kind == Kind.Prefix)
        {
            var rest = bytes;
            if (!Wire.Read(ref rest, out ulong type)) return false;
            bool uni = (Id & 2) != 0;
            if (type == (uni ? Wire.Uni : Wire.Bidi))
            {
                if (!Wire.Read(ref rest, out ulong sessionId)) return false;
                bytes = rest;
                Session = peer.Find(sessionId);
                if (Session is null || Session.IsClosed)
                {
                    _kind = Kind.Skip;
                    Abort();
                    return true;
                }
                _application = new WebTransportStream(this);
                _kind = Kind.WebTransport;
                return true;
            }
            if (uni)
            {
                bytes = rest;
                if (type is 0 or 2 or 3) peer.Critical(type);
                _decoder = type == 3;
                _kind = type switch { 0 => Kind.Control, 2 or 3 => Kind.QPack, _ => Kind.Skip };
                return true;
            }
            _kind = Kind.Request;
        }

        if (_kind is Kind.Skip or Kind.WebTransport or Kind.QPack)
        {
            if (_kind == Kind.WebTransport) Deliver(bytes);
            // Capacity zero permits only a zero-capacity update on the encoder stream.
            if (_kind == Kind.QPack && (_decoder || bytes.ContainsAnyExcept((byte)0x20)))
                throw new InvalidDataException("Dynamic QPACK instructions unsupported");
            bytes = [];
            return true;
        }

        if (!Wire.ReadFrame(ref bytes, out var frame, out var body)) return false;
        if (_kind == Kind.Control)
        {
            if (!_receivedSettings && frame != Wire.Settings) throw new InvalidDataException("Expected SETTINGS");
            if (frame == Wire.Settings)
            {
                peer.Settings(body);
                _receivedSettings = true;
            }
            else if (frame is Wire.Data or Wire.Headers) throw new InvalidDataException("Unexpected control frame");
        }
        else if (frame == Wire.Headers && Headers == null)
        {
            Headers = QPack.Decode(body);
            peer.Admit(this);
        }
        else if (frame == Wire.Data && Headers != null)
        {
            // A browser may send a close capsule even after a non-2xx response.
            // Only parse capsules for an admitted session.
            if (Session != null) Capsules(body);
        }
        else if (frame is Wire.Headers or Wire.Data or Wire.Settings)
            throw new InvalidDataException("Invalid request frame");
        return true;
    }

    private void Capsules(ReadOnlySpan<byte> body)
    {
        ReadOnlySpan<byte> pending = Wire.Join(_capsules, body);
        while (Wire.ReadFrame(ref pending, out var type, out var value))
        {
            if (type != 0x2843) continue;
            if (value.Length is < 4 or > 1028) throw new InvalidDataException("Invalid CLOSE capsule");
            Session?.Close();
        }
        _capsules = pending.ToArray();
    }

    private void Deliver(ReadOnlySpan<byte> data)
    {
        while (!data.IsEmpty)
        {
            int size = Math.Min(Wire.MaxFrame, data.Length);
            if (!Session!.Deliver(_application!, data[..size], false))
            {
                Abort();
                return;
            }
            data = data[size..];
        }
    }

    private void End()
    {
        if (_kind == Kind.WebTransport)
        {
            if (!Session!.Deliver(_application!, [], true)) Abort();
        }
        else if (_kind is Kind.Control or Kind.QPack) peer.Fail("Closed critical stream", 0x104);
        else if (_kind == Kind.Request)
        {
            peer.Detach(this);
            Finish();
        }
        else if ((Id & 2) == 0) Abort();
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static int Callback(QUIC_HANDLE* handle, void* context, QUIC_STREAM_EVENT* e)
    {
        var stream = Native.Get<H3Stream>(context);
        try { stream.Process(handle, context, e); }
        catch (Exception error) { stream.Error(error); }
        return 0;
    }

    private void Error(Exception error)
    {
        if (_kind == Kind.Request && error is InvalidDataException)
        {
            _kind = Kind.Skip;
            peer.Detach(this);
            Abort();
        }
        else peer.Fail(error.Message);
    }

    private void Process(QUIC_HANDLE* handle, void* context, QUIC_STREAM_EVENT* e)
    {
        switch (e->Type)
        {
            case QUIC_STREAM_EVENT_TYPE.RECEIVE:
                var received = e->RECEIVE;
                for (int i = 0; i < received.BufferCount; i++) Receive(received.Buffers[i].Span);
                break;
            case QUIC_STREAM_EVENT_TYPE.SEND_COMPLETE:
                peer.Buffers.Return(e->SEND_COMPLETE.ClientContext);
                break;
            case QUIC_STREAM_EVENT_TYPE.PEER_SEND_SHUTDOWN:
                End();
                break;
            case QUIC_STREAM_EVENT_TYPE.PEER_SEND_ABORTED:
            case QUIC_STREAM_EVENT_TYPE.PEER_RECEIVE_ABORTED:
                if (_kind is Kind.Control or Kind.QPack) peer.Fail("Critical stream reset", 0x104);
                Abort();
                break;
            case QUIC_STREAM_EVENT_TYPE.SHUTDOWN_COMPLETE:
                lock (_gate) _handle = null;
                if (_kind == Kind.Request) peer.Detach(this);
                peer.Api->StreamClose(handle);
                Native.Release(context);
                break;
        }
    }
}
