using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Quic;

namespace WebTransport.Interop;

internal static unsafe class Native
{
    static Native()
    {
        string file = OperatingSystem.IsWindows() ? "msquic.dll" :
            OperatingSystem.IsMacOS() ? "libmsquic.dylib" : "libmsquic.so.2";
        nint module = NativeLibrary.Load(Path.Combine(AppContext.BaseDirectory, file));
        NativeLibrary.SetDllImportResolver(typeof(Native).Assembly,
            (name, _, _) => name == "msquic" ? module : 0);
    }

    internal static QUIC_API_TABLE* Open()
    {
        var api = MsQuic.Open();
        uint* version = stackalloc uint[4];
        uint length = 16;
        if (MsQuic.StatusFailed(api->GetParam(null, MsQuic.QUIC_PARAM_GLOBAL_LIBRARY_VERSION,
            &length, version)) || version[0] != 2 || version[1] != 6 || version[2] != 5)
        {
            MsQuic.Close(api);
            throw new NotSupportedException("Expected MsQuic 2.6.5");
        }
        return api;
    }

    internal static void LoadCredential(QUIC_API_TABLE* api, QUIC_HANDLE* config, X509Certificate2 certificate)
    {
        if (!certificate.HasPrivateKey) throw new ArgumentException("Missing TLS private key");
        QUIC_CREDENTIAL_CONFIG credential = default;
        if (OperatingSystem.IsWindows())
        {
            credential.Type = QUIC_CREDENTIAL_TYPE.CERTIFICATE_CONTEXT;
            credential.CertificateContext = (void*)certificate.Handle;
            MsQuic.ThrowIfFailure(api->ConfigurationLoadCredential(config, &credential), "Schannel credential");
            GC.KeepAlive(certificate);
            return;
        }

        // Pass the OpenSSL backend an in-memory PKCS #12 blob, never a temporary key file.
        byte[] encoded = certificate.Export(X509ContentType.Pkcs12, "");
        try
        {
            fixed (byte* bytes = encoded, empty = "\0"u8)
            {
                QUIC_CERTIFICATE_PKCS12 blob = new()
                {
                    Asn1Blob = bytes, Asn1BlobLength = (uint)encoded.Length,
                    PrivateKeyPassword = (sbyte*)empty
                };
                credential.Type = QUIC_CREDENTIAL_TYPE.CERTIFICATE_PKCS12;
                credential.CertificatePkcs12 = &blob;
                MsQuic.ThrowIfFailure(api->ConfigurationLoadCredential(config, &credential), "OpenSSL credential");
            }
        }
        finally { CryptographicOperations.ZeroMemory(encoded); }
    }

    internal static void* Pin(object value) => (void*)GCHandle.ToIntPtr(GCHandle.Alloc(value));
    internal static T Get<T>(void* context) where T : class => (T)GCHandle.FromIntPtr((nint)context).Target!;
    internal static void Release(void* context) => GCHandle.FromIntPtr((nint)context).Free();
}

// The application and MsQuic callbacks share this per-connection budget. A send
// owns both its descriptor and payload until the final completion notification.
internal unsafe sealed class SendBuffers : IDisposable
{
    private const int Small = 2048;
    private readonly Stack<nint> _pool = new(32);
    private int _outstanding;

    internal QUIC_BUFFER* Rent(ReadOnlySpan<byte> prefix, ReadOnlySpan<byte> payload)
    {
        if (payload.Length > 64 * 1024) return null;
        int length = prefix.Length + payload.Length;
        lock (_pool)
        {
            if (_outstanding >= 256) return null;
            var buffer = length <= Small && _pool.TryPop(out nint item)
                ? (QUIC_BUFFER*)item
                : (QUIC_BUFFER*)NativeMemory.Alloc((nuint)(sizeof(QUIC_BUFFER) + Math.Max(length, Small)));
            buffer->Buffer = (byte*)(buffer + 1);
            buffer->Length = (uint)length;
            prefix.CopyTo(buffer->Span);
            payload.CopyTo(buffer->Span[prefix.Length..]);
            _outstanding++;
            return buffer;
        }
    }

    internal void Return(void* context)
    {
        if (context == null) return;
        lock (_pool)
        {
            _outstanding--;
            if (((QUIC_BUFFER*)context)->Length <= Small && _pool.Count < 32)
                _pool.Push((nint)context);
            else NativeMemory.Free(context);
        }
    }

    public void Dispose()
    {
        lock (_pool)
            while (_pool.TryPop(out var item)) NativeMemory.Free((void*)item);
    }
}
