// Annotated test file for csharp-tls-certificate-validation-disabled. Deliberately vulnerable: do not run.
using System.Net;
using System.Net.Http;
using System.Net.Security;

namespace Samples
{
    public class Clients
    {
        public HttpClient Lax()
        {
            // ruleid: csharp-tls-certificate-validation-disabled
            var handler = new HttpClientHandler
            {
                ServerCertificateCustomValidationCallback = (message, cert, chain, errors) => true,
            };
            return new HttpClient(handler);
        }

        public HttpClient Dangerous()
        {
            var handler = new HttpClientHandler();
            // ruleid: csharp-tls-certificate-validation-disabled
            handler.ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;
            return new HttpClient(handler);
        }

        public void Global()
        {
            // ruleid: csharp-tls-certificate-validation-disabled
            ServicePointManager.ServerCertificateValidationCallback += (sender, cert, chain, errors) => true;
        }

        public void Delegate()
        {
            // ruleid: csharp-tls-certificate-validation-disabled
            ServicePointManager.ServerCertificateValidationCallback = delegate { return true; };
        }

        public HttpClient Pinned(string thumbprint)
        {
            // ok: csharp-tls-certificate-validation-disabled
            var handler = new HttpClientHandler
            {
                ServerCertificateCustomValidationCallback = (message, cert, chain, errors) =>
                    errors == SslPolicyErrors.None || cert.GetCertHashString() == thumbprint,
            };
            return new HttpClient(handler);
        }

        public HttpClient Default()
        {
            // ok: csharp-tls-certificate-validation-disabled
            return new HttpClient(new HttpClientHandler());
        }
    }
}
