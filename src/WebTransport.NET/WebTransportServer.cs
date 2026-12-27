using System.Buffers.Binary;
using System.Net;
using System.Runtime.InteropServices;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Channels;
using Microsoft.Quic;
using WebTransport.Interop;

namespace WebTransport;

public sealed record WebTransportOptions(Uri Endpoint, Uri AllowedOrigin, X509Certificate2 Certificate)
{
    public IPAddress BindAddress { get; init; } = IPAddress.Loopback;
}

/// <summary>One HTTP/3 WebTransport endpoint. Keep the certificate alive until disposal.</summary>
public sealed unsafe class WebTransportServer : IDisposable
{
    private readonly Channel<WebTransportSession> _accepted = Channel.CreateBounded<WebTransportSession>(128);
    private readonly Channel<string> _log = Channel.CreateBounded<string>(128);
    private QUIC_HANDLE* _registration, _config, _listener;
    private void* _context;
    private int _disposed;
    internal readonly QUIC_API_TABLE* Api;
    internal readonly WebTransportOptions Options;

    public ChannelReader<WebTransportSession> Sessions => _accepted.Reader;
    public ChannelReader<string> Diagnostics => _log.Reader;
    internal void Log(string text) => _log.Writer.TryWrite(text);
    internal bool Publish(WebTransportSession session) => _accepted.Writer.TryWrite(session);

    public WebTransportServer(WebTransportOptions options)
    {
        var (endpoint, origin, certificate) = options;
        if (endpoint.Scheme != Uri.UriSchemeHttps || endpoint.Port <= 0 || endpoint.Fragment != "" ||
            endpoint.UserInfo != "" || options.BindAddress.AddressFamily != AddressFamily.InterNetwork ||
            origin.Scheme is not ("http" or "https") || origin.PathAndQuery != "/" ||
            origin.Fragment != "" || origin.UserInfo != "")
            throw new ArgumentException("Expected an HTTPS endpoint, IPv4 bind address and explicit HTTP(S) origin.");

        Options = options;
        Api = Native.Open();
        try
        {
            QUIC_HANDLE* handle;
            MsQuic.ThrowIfFailure(Api->RegistrationOpen(null, &handle), "RegistrationOpen");
            _registration = handle;
            QUIC_SETTINGS settings = default;
            settings.IsSet.DatagramReceiveEnabled = settings.DatagramReceiveEnabled = 1;
            settings.IsSet.IdleTimeoutMs = 1;
            settings.IdleTimeoutMs = 30000;
            settings.IsSet.PeerBidiStreamCount = settings.IsSet.PeerUnidiStreamCount = 1;
            settings.PeerBidiStreamCount = 64;
            settings.PeerUnidiStreamCount = 8;
            fixed (byte* protocol = "h3"u8)
            {
                QUIC_BUFFER alpn = new() { Buffer = protocol, Length = 2 };
                MsQuic.ThrowIfFailure(Api->ConfigurationOpen(_registration, &alpn, 1, &settings,
                    (uint)sizeof(QUIC_SETTINGS), null, &handle), "ConfigurationOpen");
                _config = handle;
                Native.LoadCredential(Api, _config, certificate);
                QuicAddr address = default;
                address.Family = MsQuic.QUIC_ADDRESS_FAMILY_INET;
                if (OperatingSystem.IsMacOS()) address.FamilyLen.sin_len = 16;
                options.BindAddress.TryWriteBytes(new Span<byte>(address.Ipv4.sin_addr, 4), out _);
                address.Ipv4.sin_port = BinaryPrimitives.ReverseEndianness((ushort)endpoint.Port);
                _context = Native.Pin(this);
                MsQuic.ThrowIfFailure(Api->ListenerOpen(_registration, &OnListener, _context, &handle), "ListenerOpen");
                _listener = handle;
                MsQuic.ThrowIfFailure(Api->ListenerStart(_listener, &alpn, 1, &address), "ListenerStart");
            }
        }
        catch { Dispose(); throw; }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static int OnListener(QUIC_HANDLE* listener, void* context, QUIC_LISTENER_EVENT* e)
    {
        try
        {
            if (e->Type != QUIC_LISTENER_EVENT_TYPE.NEW_CONNECTION) return 0;
            var server = Native.Get<WebTransportServer>(context);
            if (Volatile.Read(ref server._disposed) != 0) return MsQuic.QUIC_STATUS_CONNECTION_REFUSED;
            return Peer.Attach(server, e->NEW_CONNECTION.Connection, server._config);
        }
        catch { return MsQuic.QUIC_STATUS_INTERNAL_ERROR; }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        if (_listener != null) Api->ListenerClose(_listener);
        if (_context != null) Native.Release(_context);
        if (_registration != null) Api->RegistrationShutdown(_registration, 0, 0x100);
        if (_config != null) Api->ConfigurationClose(_config);
        if (_registration != null) Api->RegistrationClose(_registration);
        MsQuic.Close(Api);
        _accepted.Writer.TryComplete();
        _log.Writer.TryComplete();
        GC.KeepAlive(Options.Certificate);
    }
}
