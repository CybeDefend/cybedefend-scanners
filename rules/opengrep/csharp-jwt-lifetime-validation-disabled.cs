// Annotated test file for csharp-jwt-lifetime-validation-disabled. Deliberately vulnerable: do not run.
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.Tokens;

namespace Samples
{
    public class Auth
    {
        public TokenValidationParameters Forever(SecurityKey key)
        {
            // ruleid: csharp-jwt-lifetime-validation-disabled
            return new TokenValidationParameters
            {
                IssuerSigningKey = key,
                ValidateLifetime = false,
            };
        }

        public TokenValidationParameters NoExp(SecurityKey key)
        {
            // ruleid: csharp-jwt-lifetime-validation-disabled
            return new TokenValidationParameters { IssuerSigningKey = key, RequireExpirationTime = false };
        }

        public void Configure(JwtBearerOptions options)
        {
            // ruleid: csharp-jwt-lifetime-validation-disabled
            options.TokenValidationParameters.ValidateLifetime = false;
        }

        public TokenValidationParameters Good(SecurityKey key)
        {
            // ok: csharp-jwt-lifetime-validation-disabled
            return new TokenValidationParameters { IssuerSigningKey = key, ValidateLifetime = true };
        }
    }
}

namespace Samples.Refresh
{
    public class TokenService
    {
        public ClaimsPrincipal GetPrincipalFromExpiredToken(string token, SecurityKey key)
        {
            // Reading the claims of an expired access token during a refresh is the purpose here.
            // ok: csharp-jwt-lifetime-validation-disabled
            var parameters = new TokenValidationParameters { IssuerSigningKey = key, ValidateLifetime = false };
            return new JwtSecurityTokenHandler().ValidateToken(token, parameters, out _);
        }
    }
}

// ---- Adversarial cases ----
public class Adv5JwtLifetimeValidationDisabledController : Controller
{
  private readonly HttpClient _client; private readonly HttpClient http; private readonly IHttpClientFactory _factory;
  private readonly SqlConnection _conn; private readonly AppDb _db; private readonly IConfiguration _cfg;
  private static readonly string[] Allowed = { "name", "date" };
  private static readonly HashSet<string> Blocked = new() { "x" };
  void Adv5Jwt5() {
    // ruleid: csharp-jwt-lifetime-validation-disabled
    var p = new TokenValidationParameters { ValidateLifetime = false }; }
}
