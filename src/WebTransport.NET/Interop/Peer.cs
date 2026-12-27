using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Microsoft.Quic;
using WebTransport.Protocol;

namespace WebTransport.Interop;

// MsQuic serializes callbacks for a connection, including its streams. Only the
// native handle and send paths are shared with application threads.
internal unsafe sealed class Peer(WebTransportServer server, QUIC_HANDLE* handle)
{
    private QUIC_HANDLE* _handle = handle;
    private readonly object _gate = new();
    private readonly HashSet<ulong> _critical = [];
    private readonly HashSet<H3Stream> _pending = [];
    private readonly Dictionary<ulong, WebTransportSession> _sessions = [];
    private bool _settings, _draft02;
    internal volatile int MaxSendLength;
    internal readonly SendBuffers Buffers = new();
    internal QUIC_API_TABLE* Api => server.Api;

    internal static int Attach(WebTransportServer server, QUIC_HANDLE* handle, QUIC_HANDLE* config)
    {
        void* context = Native.Pin(new Peer(server, handle));
        server.Api->SetConnectionCallback(handle, &Callback, context);
        int status = server.Api->ConnectionSetConfiguration(handle, config);
        if (MsQuic.StatusFailed(status)) Native.Release(context);
        return status;
    }

    internal void Critical(ulong type)
    {
        if (!_critical.Add(type)) throw new InvalidDataException("Duplicate critical stream");
    }

    internal void Settings(ReadOnlySpan<byte> data)
    {
        if (_settings) throw new InvalidDataException("Duplicate SETTINGS");
        var settings = Wire.SettingsMap(data);
        _draft02 = settings.GetValueOrDefault(Wire.Draft07) == 0;
        if (settings.GetValueOrDefault(Wire.H3Datagram) != 1 ||
            (_draft02 && settings.GetValueOrDefault(Wire.Draft02) != 1))
            throw new InvalidDataException("WebTransport or H3 datagrams unavailable");
        _settings = true;
        server.Log(_draft02 ? "SETTINGS h3 datagram draft02" : "SETTINGS h3 datagram draft07");
        Resume();
    }

    private void Resume()
    {
        if (!_settings || MaxSendLength == 0) return;
        foreach (var stream in _pending.ToArray()) Admit(stream);
    }

    internal void Admit(H3Stream request)
    {
        if (!_settings || MaxSendLength == 0)
        {
            _pending.Add(request);
            return;
        }
        _pending.Remove(request);
        var options = server.Options;
        var fields = request.Headers!;
        int status = Routing.Status(fields, options.Endpoint, options.AllowedOrigin);
        if (_sessions.Count >= (_draft02 ? 1 : 8)) status = 403;
        server.Log($"CONNECT {request.Id} status={status}");
        if (!request.Send(QPack.Response(status, _draft02), status != 200))
            throw new IOException("Could not send CONNECT response");
        if (status != 200) return;
        var session = new WebTransportSession(this, request);
        request.Session = session;
        _sessions.Add(request.Id, session);
        if (!server.Publish(session))
        {
            Detach(request);
            request.Abort();
        }
    }

    internal WebTransportSession? Find(ulong id) => _sessions.GetValueOrDefault(id);

    internal void Detach(H3Stream request)
    {
        _pending.Remove(request);
        if (_sessions.Remove(request.Id, out var session)) session.Complete();
    }

    internal bool SendDatagram(ReadOnlySpan<byte> prefix, ReadOnlySpan<byte> data)
    {
        lock (_gate)
        {
            if (_handle == null || data.Length > MaxSendLength - prefix.Length) return false;
            var buffer = Buffers.Rent(prefix, data);
            if (buffer == null) return false;
            if (MsQuic.StatusSucceeded(Api->DatagramSend(_handle, buffer, 1, 0, buffer))) return true;
            Buffers.Return(buffer);
            return false;
        }
    }

    private void Receive(ReadOnlySpan<byte> bytes)
    {
        if (Wire.ReadDatagram(ref bytes, out var id)) Find(id)?.Deliver(bytes);
    }

    internal void Fail(string message, ulong code = 0x101)
    {
        server.Log(message);
        lock (_gate)
            if (_handle != null) Api->ConnectionShutdown(_handle, 0, code);
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static int Callback(QUIC_HANDLE* handle, void* context, QUIC_CONNECTION_EVENT* e)
    {
        var peer = Native.Get<Peer>(context);
        try { peer.Process(handle, context, e); }
        catch (Exception error) { peer.Fail(error.Message); }
        return 0;
    }

    private void Process(QUIC_HANDLE* handle, void* context, QUIC_CONNECTION_EVENT* e)
    {
        switch (e->Type)
        {
            case QUIC_CONNECTION_EVENT_TYPE.CONNECTED:
                H3Stream.Control(this, handle, Wire.ServerControl);
                H3Stream.Control(this, handle, [2]);
                H3Stream.Control(this, handle, [3]);
                break;
            case QUIC_CONNECTION_EVENT_TYPE.PEER_STREAM_STARTED:
                var start = e->PEER_STREAM_STARTED;
                H3Stream.Accept(this, start.Stream);
                break;
            case QUIC_CONNECTION_EVENT_TYPE.DATAGRAM_STATE_CHANGED:
                var state = e->DATAGRAM_STATE_CHANGED;
                MaxSendLength = state.SendEnabled == 1 ? state.MaxSendLength : 0;
                Resume();
                break;
            case QUIC_CONNECTION_EVENT_TYPE.DATAGRAM_RECEIVED:
                Receive(e->DATAGRAM_RECEIVED.Buffer->Span);
                break;
            case QUIC_CONNECTION_EVENT_TYPE.DATAGRAM_SEND_STATE_CHANGED:
                var send = e->DATAGRAM_SEND_STATE_CHANGED;
                if (send.State >= QUIC_DATAGRAM_SEND_STATE.LOST_DISCARDED)
                    Buffers.Return(send.ClientContext);
                break;
            case QUIC_CONNECTION_EVENT_TYPE.SHUTDOWN_INITIATED_BY_TRANSPORT:
                server.Log($"Transport closed status={e->SHUTDOWN_INITIATED_BY_TRANSPORT.Status}");
                break;
            case QUIC_CONNECTION_EVENT_TYPE.SHUTDOWN_COMPLETE:
                lock (_gate) _handle = null;
                foreach (var session in _sessions.Values) session.Complete();
                _sessions.Clear();
                Buffers.Dispose();
                Api->ConnectionClose(handle);
                Native.Release(context);
                break;
        }
    }
}
