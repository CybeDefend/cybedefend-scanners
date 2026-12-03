// Annotated test file for csharp-jwt-hardcoded-secret. Deliberately vulnerable: do not run.
using System;
using System.Text;
using JWT.Builder;
using Microsoft.Extensions.Configuration;
using Microsoft.IdentityModel.Tokens;

public class TokenService
{
    private const string SigningKey = "super-secret-signing-key-that-is-long-enough";
    private readonly IConfiguration _config;

    public TokenService(IConfiguration config) { _config = config; }

    public SecurityKey Literal()
    {
        // ruleid: csharp-jwt-hardcoded-secret
        return new SymmetricSecurityKey(Encoding.UTF8.GetBytes("my-very-secret-key-1234567890-abcdef"));
    }

    public SecurityKey Constant()
    {
        // ruleid: csharp-jwt-hardcoded-secret
        return new SymmetricSecurityKey(Encoding.ASCII.GetBytes(SigningKey));
    }

    public SecurityKey Base64()
    {
        // ruleid: csharp-jwt-hardcoded-secret
        return new SymmetricSecurityKey(Convert.FromBase64String("c2VjcmV0LWtleS1mb3Itand0LXNpZ25pbmc="));
    }

    public string JwtNet()
    {
        // ruleid: csharp-jwt-hardcoded-secret
        return JwtBuilder.Create().WithAlgorithm(new JWT.Algorithms.HMACSHA256Algorithm()).WithSecret("secret").Encode();
    }

    public SecurityKey FromConfig()
    {
        // ok: csharp-jwt-hardcoded-secret
        return new SymmetricSecurityKey(Encoding.UTF8.GetBytes(_config["Jwt:Key"]));
    }

    public SecurityKey FromEnv()
    {
        // ok: csharp-jwt-hardcoded-secret
        return new SymmetricSecurityKey(Encoding.UTF8.GetBytes(Environment.GetEnvironmentVariable("JWT_KEY")));
    }

    public string JwtNetConfig()
    {
        // ok: csharp-jwt-hardcoded-secret
        return JwtBuilder.Create().WithSecret(_config["Jwt:Secret"]).Encode();
    }
}

// ---- Adversarial cases ----
public class Adv5JwtHardcodedSecretController : Controller
{
  private readonly HttpClient _client; private readonly HttpClient http; private readonly IHttpClientFactory _factory;
  private readonly SqlConnection _conn; private readonly AppDb _db; private readonly IConfiguration _cfg;
  private static readonly string[] Allowed = { "name", "date" };
  private static readonly HashSet<string> Blocked = new() { "x" };
  void Adv5Jwt1() {
    // ruleid: csharp-jwt-hardcoded-secret
    var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes("this-is-my-very-long-jwt-secret-key")); }
  void Adv5Jwt2(IConfiguration cfg) {
    // ok: csharp-jwt-hardcoded-secret
    var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(cfg["Jwt:Key"])); }
}
