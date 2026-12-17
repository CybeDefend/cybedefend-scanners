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

// --- Flows that cross a method or a class (cross-file analysis) ---
namespace CrossMethodSamples
{
    public class LdapInjectionFlowController : Controller
    {
        private readonly ILdapInjectionService _ldapInjectionService;

        // The request value is handed to a private method of the controller.
        public IActionResult ViaPrivateMethod(string input)
        {
            RunPrivate(input);
            return Ok();
        }

        private void RunPrivate(string value)
        {
            // ruleid: csharp-ldap-injection
            var searcher = new DirectorySearcher("(&(objectClass=user)(sAMAccountName=" + value + "))");
        }

        // The request value is handed to an injected service, declared by its interface.
        public IActionResult ViaService(string input)
        {
            _ldapInjectionService.Apply(input);
            return Ok();
        }

        // Two calls deep: controller -> service -> static helper.
        public IActionResult ViaTwoCalls(string input)
        {
            _ldapInjectionService.Forward(input);
            return Ok();
        }

        // A helper that returns its argument keeps the taint.
        public IActionResult ViaIdentity(string input)
        {
            var same = Unchanged(input);
            // ruleid: csharp-ldap-injection
            var searcher = new DirectorySearcher("(&(objectClass=user)(sAMAccountName=" + same + "))");
            return Ok();
        }

        private static string Unchanged(string s)
        {
            return s;
        }

        // A helper that returns a constant, whatever it was given, drops it.
        public IActionResult ViaConstant(string input)
        {
            var constant = Constant(input);
            // ok: csharp-ldap-injection
            var searcher = new DirectorySearcher("(&(objectClass=user)(sAMAccountName=" + constant + "))");
            return Ok();
        }

        private static string Constant(string s)
        {
            return "fixed";
        }

        // The called method converts the value to a number first.
        public IActionResult ViaParsed(string input)
        {
            RunParsed(input);
            return Ok();
        }

        private void RunParsed(string value)
        {
            var number = int.Parse(value);
            // ok: csharp-ldap-injection
            var searcher = new DirectorySearcher("(&(objectClass=user)(sAMAccountName=" + number + "))");
        }

        // The record the service looked up is stored data, but the flow into the
        // lookup itself is followed.
        public IActionResult ViaLookup(string input)
        {
            var record = _ldapInjectionService.FindRecord(input);
            // ok: csharp-ldap-injection
            var searcher = new DirectorySearcher("(&(objectClass=user)(sAMAccountName=" + record.Name + "))");
            return Ok();
        }
    }

    public interface ILdapInjectionService
    {
        void Apply(string value);
        void Forward(string value);
        Record FindRecord(string key);
    }

    public class LdapInjectionService : ILdapInjectionService
    {
        public void Apply(string value)
        {
            // ruleid: csharp-ldap-injection
            var searcher = new DirectorySearcher("(&(objectClass=user)(sAMAccountName=" + value + "))");
        }

        public void Forward(string value)
        {
            LdapInjectionHelper.Run(value);
        }

        public Record FindRecord(string key)
        {
            // ruleid: csharp-ldap-injection
            var searcher = new DirectorySearcher("(&(objectClass=user)(sAMAccountName=" + key + "))");
            return new Record();
        }
    }

    public static class LdapInjectionHelper
    {
        public static void Run(string value)
        {
            // ruleid: csharp-ldap-injection
            var searcher = new DirectorySearcher("(&(objectClass=user)(sAMAccountName=" + value + "))");
        }
    }
}

// --- An HttpRequest class of the project with a Url: a call the application
// makes, not the request it serves ---
namespace Acme.Directory
{
    public class OutgoingLookup
    {
        public SearchResult Find(HttpRequest request)
        {
            // ok: csharp-ldap-injection
            var searcher = new DirectorySearcher("(&(objectClass=user)(sAMAccountName=" + request.Url + "))");
            return searcher.FindOne();
        }
    }
}
