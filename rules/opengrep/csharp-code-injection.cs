// Annotated test file for csharp-code-injection. Deliberately vulnerable: do not run.
using System.Threading.Tasks;
using Microsoft.AspNetCore.Mvc;
using Microsoft.CodeAnalysis.CSharp.Scripting;
using RazorEngine;
using RazorEngine.Templating;

namespace Samples
{
    public class TemplateController : Controller
    {
        public IActionResult Preview(string template)
        {
            // ruleid: csharp-code-injection
            var html = Engine.Razor.RunCompile(template, "preview", null, new { Name = "x" });
            return Content(html);
        }

        public async Task<IActionResult> Calc([FromQuery] string expression)
        {
            // ruleid: csharp-code-injection
            var result = await CSharpScript.EvaluateAsync<int>(expression);
            return Ok(result);
        }

        public async Task<IActionResult> Light([FromBody] TemplateRequest req, RazorLightEngine engine)
        {
            // ruleid: csharp-code-injection
            var html = await engine.CompileRenderStringAsync("key", req.Body, new { });
            return Content(html);
        }

        public IActionResult ModelOnly(string name)
        {
            // The template is constant; the request value is only the model.
            // ok: csharp-code-injection
            var html = Engine.Razor.RunCompile("Hello @Model.Name", "hello", null, new { Name = name });
            return Content(html);
        }

        public async Task<IActionResult> Fixed()
        {
            // ok: csharp-code-injection
            var v = await CSharpScript.EvaluateAsync<int>("1 + 2");
            return Ok(v);
        }
    }
}

// ---- Adversarial cases ----
public class Adv5CodeInjectionController : Controller
{
  private readonly HttpClient _client; private readonly HttpClient http; private readonly IHttpClientFactory _factory;
  private readonly SqlConnection _conn; private readonly AppDb _db; private readonly IConfiguration _cfg;
  private static readonly string[] Allowed = { "name", "date" };
  private static readonly HashSet<string> Blocked = new() { "x" };
  public async Task<IActionResult> Adv5C1(string expr) {
    // ruleid: csharp-code-injection
    return Ok(await Microsoft.CodeAnalysis.CSharp.Scripting.CSharpScript.EvaluateAsync(expr)); }
}

// ---- Adversarial cases: script hosts ----
public class Adv5CodeInjectionScriptsController : Controller
{
  public async Task<IActionResult> Adv5FullyQualified(string expr) {
    // ruleid: csharp-code-injection
    return Ok(await Microsoft.CodeAnalysis.CSharp.Scripting.CSharpScript.EvaluateAsync(expr)); }
  public IActionResult Adv5PowerShellScript(string filter) {
    using var ps = System.Management.Automation.PowerShell.Create();
    // ruleid: csharp-code-injection
    PowerShell.Create().AddScript("Get-Process | Where-Object { $_.Name -like '" + filter + "' }").Invoke();
    return Ok(); }
  public IActionResult Adv5PowerShellParameter(string name) {
    // A parameter value is data, not script text.
    // ok: csharp-code-injection
    PowerShell.Create().AddCommand("Get-Process").AddParameter("Name", name).Invoke();
    return Ok(); }
  public IActionResult Adv5DataTableExpression(string expr) {
    // DataTable.Compute evaluates a restricted expression language, not C#.
    // ok: csharp-code-injection
    var dt = new System.Data.DataTable(); return Ok(dt.Compute(expr, "")); }
}
