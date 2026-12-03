// Annotated test file for csharp-jwt-issuer-audience-validation-disabled. Deliberately vulnerable: do not run.
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.Tokens;

namespace Samples
{
    public class Auth
    {
        public TokenValidationParameters AnyIssuer(SecurityKey key)
        {
            // ruleid: csharp-jwt-issuer-audience-validation-disabled
            return new TokenValidationParameters
            {
                IssuerSigningKey = key,
                ValidateIssuer = false,
                ValidAudience = "orders-api",
            };
        }

        public TokenValidationParameters AnyAudience(SecurityKey key)
        {
            // ruleid: csharp-jwt-issuer-audience-validation-disabled
            return new TokenValidationParameters { IssuerSigningKey = key, ValidIssuer = "https://id.example.com", ValidateAudience = false };
        }

        public void Configure(JwtBearerOptions options)
        {
            // ruleid: csharp-jwt-issuer-audience-validation-disabled
            options.TokenValidationParameters.ValidateAudience = false;
        }

        public void ConfigureParams(TokenValidationParameters parameters)
        {
            // ruleid: csharp-jwt-issuer-audience-validation-disabled
            parameters.ValidateIssuer = false;
        }

        public TokenValidationParameters Good(SecurityKey key)
        {
            // ok: csharp-jwt-issuer-audience-validation-disabled
            return new TokenValidationParameters
            {
                IssuerSigningKey = key,
                ValidateIssuer = true,
                ValidIssuer = "https://id.example.com",
                ValidateAudience = true,
                ValidAudience = "orders-api",
            };
        }

        public TokenValidationParameters MultiTenant(SecurityKey key, ITenantStore tenants)
        {
            // The issuer is checked by a custom validator instead of the built-in comparison.
            // ok: csharp-jwt-issuer-audience-validation-disabled
            return new TokenValidationParameters
            {
                IssuerSigningKey = key,
                ValidateIssuer = false,
                IssuerValidator = (issuer, token, p) => tenants.IsAllowed(issuer) ? issuer : throw new SecurityTokenInvalidIssuerException(),
            };
        }

        public void Other(ServiceOptions o)
        {
            // An unrelated option with the same name.
            // ok: csharp-jwt-issuer-audience-validation-disabled
            o.ValidateAudience = false;
        }
    }
}

// ---- Adversarial cases ----
public class Adv5JwtIssuerAudienceValidationDisabledController : Controller
{
  private readonly HttpClient _client; private readonly HttpClient http; private readonly IHttpClientFactory _factory;
  private readonly SqlConnection _conn; private readonly AppDb _db; private readonly IConfiguration _cfg;
  private static readonly string[] Allowed = { "name", "date" };
  private static readonly HashSet<string> Blocked = new() { "x" };
  void Adv5Jwt6() {
    // ruleid: csharp-jwt-issuer-audience-validation-disabled
    var p = new TokenValidationParameters(); p.ValidateAudience = false; }
}
