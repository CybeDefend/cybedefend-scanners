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
