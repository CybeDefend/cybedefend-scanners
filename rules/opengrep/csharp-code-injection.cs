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
