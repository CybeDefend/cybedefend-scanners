// Annotated test file for csharp-jwt-signature-validation-disabled. Deliberately vulnerable: do not run.
using System.IdentityModel.Tokens.Jwt;
using Microsoft.IdentityModel.Tokens;

namespace Samples
{
    public class Auth
    {
        public TokenValidationParameters Unsigned()
        {
            // ruleid: csharp-jwt-signature-validation-disabled
            return new TokenValidationParameters
            {
                ValidateIssuer = true,
                RequireSignedTokens = false,
            };
        }

        public TokenValidationParameters NoCheck()
        {
            // ruleid: csharp-jwt-signature-validation-disabled
            return new TokenValidationParameters
            {
                SignatureValidator = (token, parameters) => new JwtSecurityToken(token),
            };
        }

        public void Assigned(TokenValidationParameters p)
        {
            // ruleid: csharp-jwt-signature-validation-disabled
            p.RequireSignedTokens = false;
        }

        public TokenValidationParameters Good(SecurityKey key)
        {
            // ok: csharp-jwt-signature-validation-disabled
            return new TokenValidationParameters
            {
                ValidateIssuerSigningKey = true,
                IssuerSigningKey = key,
                RequireSignedTokens = true,
            };
        }
    }
}

// ---- Adversarial cases ----
public class Adv5JwtSignatureValidationDisabledController : Controller
{
  private readonly HttpClient _client; private readonly HttpClient http; private readonly IHttpClientFactory _factory;
  private readonly SqlConnection _conn; private readonly AppDb _db; private readonly IConfiguration _cfg;
  private static readonly string[] Allowed = { "name", "date" };
  private static readonly HashSet<string> Blocked = new() { "x" };
  void Adv5Jwt4() {
    // ruleid: csharp-jwt-signature-validation-disabled
    var p = new TokenValidationParameters { RequireSignedTokens = false }; }
  void Adv5Jwt8() {
    // ruleid: csharp-jwt-signature-validation-disabled
    var p = new TokenValidationParameters { SignatureValidator = (token, parameters) => new JwtSecurityToken(token) }; }
}
