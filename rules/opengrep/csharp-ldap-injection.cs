// Annotated test file for csharp-ldap-injection. Deliberately vulnerable: do not run.
using System.DirectoryServices;
using System.DirectoryServices.Protocols;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Mvc;

namespace Samples
{
    public class DirectoryController : Controller
    {
        public IActionResult Find(string user)
        {
            // ruleid: csharp-ldap-injection
            var searcher = new DirectorySearcher("(&(objectClass=user)(sAMAccountName=" + user + "))");
            return Ok(searcher.FindOne());
        }

        public IActionResult FindFilter([FromQuery] string mail)
        {
            var searcher = new DirectorySearcher(new DirectoryEntry("LDAP://dc=example,dc=com"));
            // ruleid: csharp-ldap-injection
            searcher.Filter = $"(mail={mail})";
            return Ok(searcher.FindAll());
        }

        public IActionResult Protocols(string cn, LdapConnection conn)
        {
            // ruleid: csharp-ldap-injection
            var req = new SearchRequest("dc=example,dc=com", "(cn=" + cn + ")", SearchScope.Subtree);
            return Ok(conn.SendRequest(req));
        }

        public IActionResult Escaped(string user)
        {
            // ok: csharp-ldap-injection
            var searcher = new DirectorySearcher("(sAMAccountName=" + LdapFilterEncode(user) + ")");
            return Ok(searcher.FindOne());
        }

        public IActionResult Validated(string user)
        {
            if (!Regex.IsMatch(user, "^[A-Za-z0-9._-]+$"))
            {
                return BadRequest();
            }
            // ok: csharp-ldap-injection
            var searcher = new DirectorySearcher("(sAMAccountName=" + user + ")");
            return Ok(searcher.FindOne());
        }

        public IActionResult Constant()
        {
            // ok: csharp-ldap-injection
            var searcher = new DirectorySearcher("(objectClass=group)");
            return Ok(searcher.FindAll());
        }
    }
}

// ---- Adversarial cases ----
public class Adv5LdapInjectionController : Controller
{
  private readonly HttpClient _client; private readonly HttpClient http; private readonly IHttpClientFactory _factory;
  private readonly SqlConnection _conn; private readonly AppDb _db; private readonly IConfiguration _cfg;
  private static readonly string[] Allowed = { "name", "date" };
  private static readonly HashSet<string> Blocked = new() { "x" };
  public IActionResult Adv5L1(string user) {
    // ruleid: csharp-ldap-injection
    var s = new DirectorySearcher(); s.Filter = "(&(objectClass=user)(sAMAccountName=" + user + "))"; return Ok(s.FindOne()); }
  public IActionResult Adv5L2(string user) {
    // ruleid: csharp-ldap-injection
    var s = new DirectorySearcher($"(uid={user})"); return Ok(s.FindAll()); }
  public IActionResult Adv5L3(string user) {
    // ok: csharp-ldap-injection
    var s = new DirectorySearcher("(uid=" + Microsoft.Security.Application.Encoder.LdapFilterEncode(user) + ")"); return Ok(s.FindAll()); }
  public IActionResult Adv5L4(string user) {
    if (!Regex.IsMatch(user, "^[a-zA-Z0-9]+$")) return BadRequest();
    var s = new DirectorySearcher("(uid=" + user + ")"); return Ok(s.FindAll()); }
  // ok: csharp-ldap-injection
  // xpath
}
