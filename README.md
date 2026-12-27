# WebTransport.NET

An experimental .NET 11 server for browser WebTransport over HTTP/3. It calls MsQuic directly from C# and supports Native AOT publishing. One UDP listener handles HTTP/3 control streams, extended CONNECT requests, reliable streams and HTTP datagrams.

**Scope** · This is an interoperability prototype for controlled testing. The verified path is Apple Silicon macOS with MsQuic 2.6.5, Edge 159 and Chromium 147. Both browsers negotiated the draft-02 WebTransport profile with RFC 9297 datagrams. The HTTP/3 implementation is intentionally limited to this endpoint.

## Run a real browser against the Native AOT sample

Install .NET SDK 11, Xcode command-line tools, CMake, Ninja, Perl, Node.js 20+ and npm. On an Apple Silicon Mac, from the repository root run

```sh
bash scripts/build-macos.sh
dotnet build -c Release
dotnet run --project tests/Checks -c Release
dotnet publish samples/Echo -c Release -r osx-arm64 -o artifacts/echo
npm ci --prefix tests/browser
tests/browser/node_modules/.bin/playwright-core install chromium
node tests/browser/check.mjs
```

With Microsoft Edge already installed, skip the Chromium download and run `BROWSER_CHANNEL=msedge node tests/browser/check.mjs`. Set `BROWSER_PATH` to select an existing Chromium executable. An optional first argument sets the path to the published Echo executable.

The script starts two local HTTP origins and the published server on loopback ports. The sample generates a short-lived P-256 certificate in memory. The browser pins its SHA-256 hash for this run. No trust-store changes or browser security overrides are needed.

Each run verifies disabled dynamic code, two concurrent connections with distinct payloads, a reconnect, three 33,123-byte reliable stream echoes including FIN, server-initiated datagrams, and 360 byte-checked datagram echoes spanning 28 to 1,152 bytes. It checks path and origin rejection against the server diagnostics and stops the server with a stream still open. The sample also checks local rejection above the negotiated send limit. The checks cover functional loopback behavior. Throughput and packet loss require separate measurements.

## Embed the server

Reference [WebTransport.NET.csproj](src/WebTransport.NET/WebTransport.NET.csproj) and copy the corresponding MsQuic binary next to your executable. [Echo.csproj](samples/Echo/Echo.csproj) shows the publish rule. On the tested macOS path use `native/libmsquic.dylib`. The build script downloads hash-checked source archives for MsQuic and its pinned OpenSSL dependency. No native binaries are checked in.

```csharp
using System.Security.Cryptography.X509Certificates;
using WebTransport;

using var certificate = X509Certificate2.CreateFromPemFile("cert.pem", "key.pem");
using var server = new WebTransportServer(new(
    new Uri("https://127.0.0.1:4443/v1/wt"),
    new Uri("https://example.org"),
    certificate));

await foreach (var session in server.Sessions.ReadAllAsync())
    _ = ReceiveAsync(session);

static async Task ReceiveAsync(WebTransportSession session)
{
    await foreach (var data in session.Datagrams.ReadAllAsync())
        if (!session.TrySendDatagram(data.Span)) break;
    session.Close();
}
```

Use a browser-trusted certificate for the target name, or use the pinning flow in [the browser test](tests/browser/check.mjs) for development. The minimal example handles datagrams only. See [the sample](samples/Echo/Program.cs) for concurrent datagram and stream handling.

- `Endpoint` supplies the authority, path, query and UDP port. `BindAddress` defaults to IPv4 loopback. `AllowedOrigin` must be a single HTTP(S) origin. Match host, path and origin before accepting a session. Authenticate clients separately before accepting application commands.
- `Sessions` and `Diagnostics` are bounded channel readers. Keep the certificate alive until server disposal. Session IDs are CONNECT stream IDs, unique within one connection only. Use the session object as a key.
- `Datagrams` contains owned payloads after removal of the Quarter Stream ID. `MaxDatagramSize` changes with the path. `TrySendDatagram` copies the payload and returns whether MsQuic accepted it for sending. Delivery, order and retries are application concerns.
- `Streams` supplies ordered chunks per client-initiated stream. Different streams may interleave. Reassemble application frames across chunks. A final empty chunk signals FIN. Reply on a bidirectional stream with `chunk.Stream.TryWrite(data, finish)`. Each write accepts at most 64 KiB. Client-initiated unidirectional streams are receive-only.
- An overloaded session drops incoming datagrams or aborts the affected reliable stream. Each receive queue holds 128 entries. A connection permits 256 outstanding sends and reuses up to 32 small native buffers. Send buffers are returned on final completion or immediate failure. Received payloads currently allocate managed arrays.
- Call `session.Close()` to end a session. Dispose the server to stop accepting, shut down connections and release the registration. The native module stays loaded for the process lifetime.

## Limitations

The server advertises draft-02 and draft-07 compatibility settings. Draft-07 multiplexing on a single connection is unverified. There is no draft-17 support, server-created data stream API, dynamic QPACK table, generic HTTP service, client implementation or fallback transport. The implementation uses a 16 KiB HTTP/3 frame limit and requires the CONNECT session to exist before accepting a data stream. It does not provide full HTTP/3 or WebTransport conformance.

Windows and Linux have unverified loading paths for `msquic.dll` with Schannel and `libmsquic.so.2` with OpenSSL. Use a matching 2.6.5 build. Schannel requires an accessible certificate private key. Unix credential loading exports the supplied certificate and key to an in-memory PKCS #12 blob. The macOS build uses the upstream pinned OpenSSL development snapshot. Dependency review, certificate chain handling, rate and resource limits, interoperability across versions and platforms, and load testing are required before public deployment.

## References and license

The wire format uses [HTTP/3](https://www.rfc-editor.org/rfc/rfc9114), [QPACK](https://www.rfc-editor.org/rfc/rfc9204), [QUIC DATAGRAM](https://www.rfc-editor.org/rfc/rfc9221), [HTTP Datagrams](https://www.rfc-editor.org/rfc/rfc9297) and the [WebTransport over HTTP/3 drafts](https://datatracker.ietf.org/doc/draft-ietf-webtrans-http3/).

Released under the [MIT License](LICENSE). See [third-party notices](THIRD-PARTY-NOTICES.md) for imported source and native dependencies.
