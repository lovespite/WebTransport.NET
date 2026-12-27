using System.Net;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using WebTransport;

var origin = new Uri(args.ElementAtOrDefault(0) ?? "http://127.0.0.1:8080");
int port = args.Length > 1 ? int.Parse(args[1]) : 4443;
var endpoint = new Uri($"https://127.0.0.1:{port}/v1/wt");
using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256);
var san = new SubjectAlternativeNameBuilder();
san.AddIpAddress(IPAddress.Loopback);
san.AddDnsName("localhost");
request.CertificateExtensions.Add(san.Build());
request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
    new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));
var now = DateTimeOffset.UtcNow;
using var certificate = request.CreateSelfSigned(now.AddMinutes(-5), now.AddDays(2));
using var server = new WebTransportServer(new(endpoint, origin, certificate));
var logs = Task.Run(async () =>
{
    await foreach (var entry in server.Diagnostics.ReadAllAsync()) Console.Error.WriteLine(entry);
});
var accept = Task.Run(async () =>
{
    await foreach (var session in server.Sessions.ReadAllAsync()) _ = Echo(session);
});
var fingerprint = Convert.ToBase64String(certificate.GetCertHash(HashAlgorithmName.SHA256));
Console.WriteLine($"READY {endpoint} {fingerprint} dynamicCode={RuntimeFeature.IsDynamicCodeSupported}");
Console.ReadLine();
server.Dispose();
await Task.WhenAll(accept, logs);

static async Task Echo(WebTransportSession session)
{
    try
    {
        if (session.TrySendDatagram(new byte[session.MaxDatagramSize + 1]))
            throw new InvalidOperationException("Oversized datagram accepted");
        await Task.WhenAll(Packets(session), Streams(session));
    }
    catch (Exception ex) { Console.Error.WriteLine(ex.Message); }
    finally { session.Close(); }
}

static async Task Packets(WebTransportSession session)
{
    await foreach (var data in session.Datagrams.ReadAllAsync())
        if (!session.TrySendDatagram(data.Span)) Console.Error.WriteLine("Datagram not queued");
}

static async Task Streams(WebTransportSession session)
{
    await foreach (var chunk in session.Streams.ReadAllAsync())
    {
        if (chunk.Stream.CanWrite && !chunk.Stream.TryWrite(chunk.Data.Span, chunk.Fin))
            chunk.Stream.Abort();
        if (chunk.Fin) session.TrySendDatagram("server-push"u8);
    }
}
