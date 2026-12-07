// Annotated test file for csharp-identity-lockout-disabled. Deliberately vulnerable: do not run.
using System.Threading.Tasks;
using Microsoft.AspNetCore.Identity;

namespace Samples
{
    public class LoginService
    {
        private readonly SignInManager<AppUser> _signInManager;

        public async Task<SignInResult> Login(string user, string password, bool remember)
        {
            // ruleid: csharp-identity-lockout-disabled
            return await _signInManager.PasswordSignInAsync(user, password, remember, lockoutOnFailure: false);
        }

        public async Task<SignInResult> Check(AppUser user, string password)
        {
            // ruleid: csharp-identity-lockout-disabled
            return await _signInManager.CheckPasswordSignInAsync(user, password, false);
        }

        public async Task<SignInResult> Good(string user, string password, bool remember)
        {
            // ok: csharp-identity-lockout-disabled
            return await _signInManager.PasswordSignInAsync(user, password, remember, lockoutOnFailure: true);
        }
    }
}

// ---- Adversarial cases ----
public class Adv5IdentityLockoutDisabledController : Controller
{
  private readonly HttpClient _client; private readonly HttpClient http; private readonly IHttpClientFactory _factory;
  private readonly SqlConnection _conn; private readonly AppDb _db; private readonly IConfiguration _cfg;
  private static readonly string[] Allowed = { "name", "date" };
  private static readonly HashSet<string> Blocked = new() { "x" };
  private readonly HttpClient _http; private static readonly string[] AllowedTools = { "git", "ls" };
  private readonly IMongoCollection<BsonDocument> _users; private readonly SignInManager<User> _signIn;
  public async Task<IActionResult> Adv5Lo1(string user, string pass) {
    // ruleid: csharp-identity-lockout-disabled
    var r = await _signIn.PasswordSignInAsync(user, pass, false, lockoutOnFailure: false); return Ok(r); }
  public async Task<IActionResult> Adv5Lo2(string user, string pass) {
    // ok: csharp-identity-lockout-disabled
    var r = await _signIn.PasswordSignInAsync(user, pass, false, lockoutOnFailure: true); return Ok(r); }
  public async Task<IActionResult> Adv5Lo3(User user, string pass) {
    // ruleid: csharp-identity-lockout-disabled
    var r = await _signIn.CheckPasswordSignInAsync(user, pass, false); return Ok(r); }
}
