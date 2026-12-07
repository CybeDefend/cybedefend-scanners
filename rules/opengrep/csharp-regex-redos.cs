// Annotated test file for csharp-regex-redos. Deliberately vulnerable: do not run.
using System;
using System.Text.RegularExpressions;

namespace Samples
{
    public class Validators
    {
        public bool Words(string input)
        {
            // ruleid: csharp-regex-redos
            return Regex.IsMatch(input, @"^(\w+\s?)*$");
        }

        public bool Classic(string input)
        {
            // ruleid: csharp-regex-redos
            var re = new Regex("^(a+)+$");
            return re.IsMatch(input);
        }

        public bool Escaped(string input)
        {
            // ruleid: csharp-regex-redos
            return Regex.IsMatch(input, "^(\\d*)*$", RegexOptions.IgnoreCase);
        }

        public string Cleanup(string input)
        {
            // ruleid: csharp-regex-redos
            return Regex.Replace(input, @"([a-zA-Z0-9]+)*@", "");
        }

        public bool Domain(string input)
        {
            // The dot separator makes each repetition unambiguous.
            // ok: csharp-regex-redos
            return Regex.IsMatch(input, @"^([a-z0-9-]+\.)+[a-z]{2,}$");
        }

        public bool Simple(string input)
        {
            // ok: csharp-regex-redos
            return Regex.IsMatch(input, @"^\w+$");
        }

        public bool WithTimeout(string input)
        {
            // ok: csharp-regex-redos
            var re = new Regex(@"^(\w+\s?)*$", RegexOptions.None, TimeSpan.FromSeconds(1));
            return re.IsMatch(input);
        }

        public bool NonBacktracking(string input)
        {
            // ok: csharp-regex-redos
            return Regex.IsMatch(input, @"^(\w+\s?)*$", RegexOptions.NonBacktracking);
        }

        public bool StaticTimeout(string input)
        {
            // ok: csharp-regex-redos
            return Regex.IsMatch(input, @"^(\w+\s?)*$", RegexOptions.None, TimeSpan.FromMilliseconds(200));
        }

        public bool Dynamic(string input, string pattern)
        {
            // A pattern held in a variable is not inspected here.
            // ok: csharp-regex-redos
            return Regex.IsMatch(input, pattern);
        }

        public bool Alternation(string input)
        {
            // ok: csharp-regex-redos
            return Regex.IsMatch(input, @"^(GET|POST)+$");
        }
    }
}

// ---- Adversarial cases ----
public class Adv5RegexRedosController : Controller
{
  private readonly HttpClient _client; private readonly HttpClient http; private readonly IHttpClientFactory _factory;
  private readonly SqlConnection _conn; private readonly AppDb _db; private readonly IConfiguration _cfg;
  private static readonly string[] Allowed = { "name", "date" };
  private static readonly HashSet<string> Blocked = new() { "x" };
  void Adv5Redos1(string input) {
    // ruleid: csharp-regex-redos
    var ok = Regex.IsMatch(input, "^(a+)+$"); }
  void Adv5Redos2(string input) {
    // ok: csharp-regex-redos
    var ok = Regex.IsMatch(input, "^(a+)+$", RegexOptions.None, TimeSpan.FromSeconds(1)); }
  void Adv5Redos3(string input) {
    // ok: csharp-regex-redos
    var ok = Regex.IsMatch(input, "^[a-z]+$"); }
  void Adv5Redos4(string input) {
    // ruleid: csharp-regex-redos
    var re = new Regex(@"^(\w+\s?)*$"); re.IsMatch(input); }
  void Adv5Redos5(string input) {
    // ok: csharp-regex-redos
    var re = new Regex("^(a+)+$", RegexOptions.NonBacktracking); }
}
