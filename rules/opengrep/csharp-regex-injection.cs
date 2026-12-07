// Annotated test file for csharp-regex-injection. Deliberately vulnerable: do not run.
using System;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Mvc;

namespace Samples
{
    public class SearchController : Controller
    {
        public IActionResult Filter(string pattern, string[] names)
        {
            // ruleid: csharp-regex-injection
            var re = new Regex(pattern);
            return Ok(Array.FindAll(names, n => re.IsMatch(n)));
        }

        public IActionResult Match([FromQuery] string expr, string text)
        {
            // ruleid: csharp-regex-injection
            return Ok(Regex.IsMatch(text, expr, RegexOptions.IgnoreCase));
        }

        public IActionResult Replace(string find, string body)
        {
            // ruleid: csharp-regex-injection
            return Ok(Regex.Replace(body, "(" + find + ")+", "<b>$1</b>"));
        }

        public IActionResult Escaped(string term, string text)
        {
            // ok: csharp-regex-injection
            return Ok(Regex.IsMatch(text, Regex.Escape(term)));
        }

        public IActionResult WithTimeout(string pattern, string text)
        {
            // ok: csharp-regex-injection
            return Ok(Regex.IsMatch(text, pattern, RegexOptions.None, TimeSpan.FromMilliseconds(100)));
        }

        public IActionResult CtorTimeout(string pattern)
        {
            // ok: csharp-regex-injection
            var re = new Regex(pattern, RegexOptions.None, TimeSpan.FromMilliseconds(100));
            return Ok(re.ToString());
        }

        public IActionResult NonBacktracking(string pattern, string text)
        {
            // ok: csharp-regex-injection
            return Ok(Regex.IsMatch(text, pattern, RegexOptions.NonBacktracking));
        }

        public IActionResult UserTextAsInput(string text)
        {
            // The request value is the input, the pattern is constant.
            // ok: csharp-regex-injection
            return Ok(Regex.IsMatch(text, "^[a-z]+$"));
        }
    }
}

// ---- Adversarial cases ----
public class Adv5RegexInjectionController : Controller
{
  private readonly HttpClient _client; private readonly HttpClient http; private readonly IHttpClientFactory _factory;
  private readonly SqlConnection _conn; private readonly AppDb _db; private readonly IConfiguration _cfg;
  private static readonly string[] Allowed = { "name", "date" };
  private static readonly HashSet<string> Blocked = new() { "x" };
  public IActionResult Adv5RX1(string pattern, string input) {
    // ruleid: csharp-regex-injection
    return Ok(Regex.IsMatch(input, pattern)); }
  public IActionResult Adv5RX2(string pattern, string input) {
    // ok: csharp-regex-injection
    return Ok(Regex.IsMatch(input, Regex.Escape(pattern))); }
  public IActionResult Adv5RX3(string pattern, string input) {
    // ok: csharp-regex-injection
    return Ok(Regex.IsMatch(input, pattern, RegexOptions.None, TimeSpan.FromMilliseconds(100))); }
  public IActionResult Adv5RX4(string pattern, string input) {
    // ruleid: csharp-regex-injection
    var re = new Regex("^" + pattern + "$"); return Ok(re.IsMatch(input)); }
  public IActionResult Adv5RX5(string pattern, string input) {
    return Ok(Regex.IsMatch(pattern, "^[a-z]+$")); }
  // ok: csharp-regex-injection
  // reflection
}

// ---- Adversarial cases: stored data, link builders, static helpers ----
public class Adv5RegexInjectionBController : Controller
{
  private readonly HttpClient _client; private readonly HttpClient http; private readonly IHttpClientFactory _factory;
  private readonly SqlConnection _conn; private readonly AppDb _db; private readonly IConfiguration _cfg;
  private static readonly string[] Allowed = { "name", "date" };
  private static readonly HashSet<string> Blocked = new() { "x" };
  public static string Adv5Extract(string url, string param, int size) {
    var m = Regex.Match(url, param + "=([a-f0-9A-F]{" + size + "})");
    // ok: csharp-regex-injection
    return m.Value; }
  public IActionResult Adv5Rx(string url, string param) {
    // ruleid: csharp-regex-injection
    var m = Regex.Match(url, param + "=([a-f0-9A-F]+)");
    return Ok(m.Value); }
}
