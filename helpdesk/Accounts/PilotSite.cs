using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace Helpdesk;

public sealed record PilotSite(IPAddress Local, IPAddress Receiver, X509Certificate2 Certificate,
    ReceiverBinding? Binding = null)
{
    public VisitPair? Pair { get; init; }
    public const string Origin = "https://helpdesk-account.home.lab:48733";
    private sealed record Deployment(string Listen, string Receiver, string Leaf, ReceiverBinding? Binding = null);
    static IPAddress Lab(string text)
    {
        var ip=IPAddress.Parse(text);
        var bytes=ip.GetAddressBytes();
        if (bytes is not [192,168,_,>0 and <255] || ip.ToString()!=text)
            throw new InvalidDataException("Expected a private IPv4 endpoint");
        return ip;
    }
    public bool Allowed(IPAddress? remote, PathString path)
    {
        if (path.StartsWithSegments("/receiver"))
            return Binding != null && Receiver.Equals(remote) &&
                (path == "/receiver/begin" || path == "/receiver/enrol" ||
                 (Pair != null && path == "/receiver/visit"));
        return Local.Equals(remote) || (Receiver.Equals(remote) && path == "/health");
    }

    public static PilotSite Load()
    {
        var filename=Path.Combine(AppContext.BaseDirectory,"pilot.json");
        var d=JsonSerializer.Deserialize<Deployment>(File.ReadAllBytes(filename)) ?? throw new InvalidDataException();
        var listen=Lab(d.Listen);
        var receiver=Lab(d.Receiver);
        if (listen.Equals(receiver) || d.Leaf.Length!=64 || !d.Leaf.All(char.IsAsciiHexDigit))
            throw new InvalidDataException("Check pilot bindings");
        using var store=new X509Store(StoreName.My,StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        var cert=store.Certificates.Single(c=>c.GetCertHashString(System.Security.Cryptography.HashAlgorithmName.SHA256)==d.Leaf);
        if(!cert.HasPrivateKey || !cert.MatchesHostname(new Uri(Origin).Host,false,false)
            || cert.NotAfter<=DateTime.Now || cert.NotBefore>DateTime.Now)
            throw new InvalidDataException("Unavailable pilot certificate");
        d.Binding?.Validate();
        return new(listen,receiver,cert,d.Binding);
    }
}
