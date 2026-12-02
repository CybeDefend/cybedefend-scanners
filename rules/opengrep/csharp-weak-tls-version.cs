// Annotated test file for csharp-weak-tls-version. Deliberately vulnerable: do not run.
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Security.Authentication;

public class Clients
{
    public HttpClient Legacy()
    {
        var handler = new HttpClientHandler
        {
            // ruleid: csharp-weak-tls-version
            SslProtocols = SslProtocols.Tls | SslProtocols.Tls12,
        };
        return new HttpClient(handler);
    }

    public void Global()
    {
        // ruleid: csharp-weak-tls-version
        ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls11;
        // ruleid: csharp-weak-tls-version
        ServicePointManager.SecurityProtocol |= SecurityProtocolType.Ssl3;
    }

    public void Stream(SslStream stream)
    {
        // ruleid: csharp-weak-tls-version
        stream.AuthenticateAsClient("legacy.example.org", null, SslProtocols.Tls, false);
    }

    public HttpClient Modern()
    {
        var handler = new HttpClientHandler
        {
            // ok: csharp-weak-tls-version
            SslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
        };
        // ok: csharp-weak-tls-version
        ServicePointManager.SecurityProtocol = SecurityProtocolType.SystemDefault;
        return new HttpClient(handler);
    }

    public string Describe(SslStream stream)
    {
        // ok: csharp-weak-tls-version
        if (stream.SslProtocol == SslProtocols.Tls) return "legacy";
        switch (stream.SslProtocol)
        {
            // ok: csharp-weak-tls-version
            case SslProtocols.Tls11:
                return "old";
        }
        return "ok";
    }

    public void Disable()
    {
        // ok: csharp-weak-tls-version
        ServicePointManager.SecurityProtocol &= ~SecurityProtocolType.Tls;
    }
}
