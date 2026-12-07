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

// ---- CodeDOM: request text compiled as source ----
public class LegacyFormulaHandler
{
  public void Compile(HttpRequest req, System.CodeDom.Compiler.CodeDomProvider provider, System.CodeDom.Compiler.CompilerParameters cp) {
    string body = req.Params.Get("formula");
    // ruleid: csharp-code-injection
    var result = provider.CompileAssemblyFromSource(cp, "class F { static double Run() { return " + body + "; } }");
  }
  public void CompileFixed(HttpRequest req, System.CodeDom.Compiler.CodeDomProvider provider, System.CodeDom.Compiler.CompilerParameters cp) {
    // ok: csharp-code-injection
    var result = provider.CompileAssemblyFromSource(cp, "class F { static double Run() { return 42; } }");
  }
}

public class ParsedFormulaHandler
{
  public void CompileNumber(HttpRequest req, CodeDomProvider compiler, CompilerParameters cp) {
    string raw = req.QueryString["n"];
    int n = int.Parse(raw);
    // ok: csharp-code-injection
    var a = compiler.CompileAssemblyFromSource(cp, "class F { static int Run() { return " + n + "; } }");
    // the parser accepted the string, so it holds only a number
    // ok: csharp-code-injection
    var b = compiler.CompileAssemblyFromSource(cp, "class F { static int Run() { return " + raw + "; } }");
  }
  public void CompileInline(HttpRequest req, CodeDomProvider compiler, CompilerParameters cp) {
    // ok: csharp-code-injection
    var a = compiler.CompileAssemblyFromSource(cp, "class F { static int Run() { return " + int.Parse(req.QueryString["n"]) + "; } }");
  }
  public void CompileOther(HttpRequest req, CodeDomProvider compiler, CompilerParameters cp) {
    int n = int.Parse(req.QueryString["n"]);
    // parsing one value says nothing about another
    // ruleid: csharp-code-injection
    var a = compiler.CompileAssemblyFromSource(cp, "class F { static int Run() { return " + req.QueryString["expr"] + "; } }");
  }
}
