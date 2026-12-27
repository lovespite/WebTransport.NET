namespace WebTransport.Protocol;

internal static class Routing
{
    internal static int Status(Dictionary<string, string> fields, Uri endpoint, Uri origin)
    {
        if (fields.GetValueOrDefault(":method") != "CONNECT" ||
            fields.GetValueOrDefault(":protocol") != "webtransport" ||
            fields.GetValueOrDefault(":scheme") != "https") return 400;
        if (!string.Equals(fields.GetValueOrDefault(":authority"), endpoint.Authority,
            StringComparison.OrdinalIgnoreCase) || fields.GetValueOrDefault(":path") != endpoint.PathAndQuery)
            return 404;
        return fields.GetValueOrDefault("origin") == origin.GetLeftPart(UriPartial.Authority) ? 200 : 403;
    }
}
