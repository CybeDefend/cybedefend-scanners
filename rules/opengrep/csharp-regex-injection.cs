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

// --- Flows that cross a method or a class (cross-file analysis) ---
namespace CrossMethodSamples
{
    public class RegexInjectionFlowController : Controller
    {
        private readonly IRegexInjectionService _regexInjectionService;

        // The request value is handed to a private method of the controller.
        public IActionResult ViaPrivateMethod(string input)
        {
            RunPrivate(input);
            return Ok();
        }

        private void RunPrivate(string value)
        {
            // ruleid: csharp-regex-injection
            var re = new Regex(value);
        }

        // The request value is handed to an injected service, declared by its interface.
        public IActionResult ViaService(string input)
        {
            _regexInjectionService.Apply(input);
            return Ok();
        }

        // Two calls deep: controller -> service -> static helper.
        public IActionResult ViaTwoCalls(string input)
        {
            _regexInjectionService.Forward(input);
            return Ok();
        }

        // A helper that returns its argument keeps the taint.
        public IActionResult ViaIdentity(string input)
        {
            var same = Unchanged(input);
            // ruleid: csharp-regex-injection
            var re = new Regex(same);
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
            // ok: csharp-regex-injection
            var re = new Regex(constant);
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
            // ok: csharp-regex-injection
            var re = new Regex(number);
        }

        // The record the service looked up is stored data, but the flow into the
        // lookup itself is followed.
        public IActionResult ViaLookup(string input)
        {
            var record = _regexInjectionService.FindRecord(input);
            // ok: csharp-regex-injection
            var re = new Regex(record.Name);
            return Ok();
        }
    }

    public interface IRegexInjectionService
    {
        void Apply(string value);
        void Forward(string value);
        Record FindRecord(string key);
    }

    public class RegexInjectionService : IRegexInjectionService
    {
        public void Apply(string value)
        {
            // ruleid: csharp-regex-injection
            var re = new Regex(value);
        }

        public void Forward(string value)
        {
            RegexInjectionHelper.Run(value);
        }

        public Record FindRecord(string key)
        {
            // ruleid: csharp-regex-injection
            var re = new Regex(key);
            return new Record();
        }
    }

    public static class RegexInjectionHelper
    {
        public static void Run(string value)
        {
            // ruleid: csharp-regex-injection
            var re = new Regex(value);
        }
    }
}
