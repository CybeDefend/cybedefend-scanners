// Annotated test file for csharp-csv-formula-injection. Deliberately vulnerable: do not run.
using System.Globalization;
using System.Collections.Generic;
using System.IO;
using CsvHelper;
using CsvHelper.Configuration;
using Microsoft.AspNetCore.Mvc;
using OfficeOpenXml;

namespace Shop.Controllers
{
    public class ExportController : Controller
    {
        private readonly IOrderService _orderService;

        public IActionResult Export([FromQuery] string name, [FromQuery] int count)
        {
            using var writer = new StringWriter();
            using var csv = new CsvWriter(writer, CultureInfo.InvariantCulture);
            // ruleid: csharp-csv-formula-injection
            csv.WriteField(name);
            var rows = new List<string[]> { new[] { "Title", "Report for " + name } };
            // ruleid: csharp-csv-formula-injection
            csv.WriteRecords(rows);
            // ok: csharp-csv-formula-injection
            csv.WriteField(CsvSanitizer.EscapeFormula(name));
            // ok: csharp-csv-formula-injection
            csv.WriteField(count);
            // ok: csharp-csv-formula-injection
            csv.WriteField("Name");
            // ok: csharp-csv-formula-injection
            csv.WriteField("'" + name);
            // Stored rows are not request text (known limit of this rule).
            var orders = _orderService.ListForCustomer(name);
            // ok: csharp-csv-formula-injection
            csv.WriteRecords(orders);
            return Content(writer.ToString(), "text/csv");
        }

        [HttpPost]
        public IActionResult Escaped([FromBody] NoteForm form)
        {
            var config = new CsvConfiguration(CultureInfo.InvariantCulture) { InjectionOptions = InjectionOptions.Escape };
            using var writer = new StringWriter();
            using var csv = new CsvWriter(writer, config);
            // ok: csharp-csv-formula-injection
            csv.WriteRecord(form);
            return Content(writer.ToString(), "text/csv");
        }

        [HttpPost]
        public IActionResult Plain([FromBody] NoteForm form)
        {
            using var writer = new StringWriter();
            using var csv = new CsvWriter(writer, CultureInfo.InvariantCulture);
            // ruleid: csharp-csv-formula-injection
            csv.WriteRecord(form);
            var note = form.Note;
            if (note.StartsWith("=") || note.StartsWith("+"))
            {
                note = "'" + note;
            }
            // ok: csharp-csv-formula-injection
            csv.WriteField(note);
            return Content(writer.ToString(), "text/csv");
        }

        public IActionResult Formula(string expr)
        {
            using var package = new ExcelPackage();
            var sheet = package.Workbook.Worksheets.Add("S");
            // ruleid: csharp-csv-formula-injection
            sheet.Cells["A1"].Formula = expr;
            // ok: csharp-csv-formula-injection
            sheet.Cells["A2"].Formula = "SUM(B1:B3)";
            // ok: csharp-csv-formula-injection
            sheet.Cells["A3"].Value = expr;
            return Ok();
        }
    }
}

// ---- Adversarial cases ----
public class Adv5CsvFormulaInjectionController : Controller
{
  private readonly HttpClient _client; private readonly HttpClient http; private readonly IHttpClientFactory _factory;
  private readonly SqlConnection _conn; private readonly AppDb _db; private readonly IConfiguration _cfg;
  private static readonly string[] Allowed = { "name", "date" };
  private static readonly HashSet<string> Blocked = new() { "x" };
  private readonly HttpClient _http; private static readonly string[] AllowedTools = { "git", "ls" };
  private readonly IMongoCollection<BsonDocument> _users; private readonly SignInManager<User> _signIn;
  public IActionResult Adv5Csv1(string note, CsvWriter csv) {
    // ruleid: csharp-csv-formula-injection
    csv.WriteField(note); return Ok(); }
  public IActionResult Adv5Csv2(int qty, CsvWriter csv) {
    // ok: csharp-csv-formula-injection
    csv.WriteField(qty); return Ok(); }
  public IActionResult Adv5Csv3(string note, CsvWriter csv) {
    // ok: csharp-csv-formula-injection
    csv.WriteField(CsvSafe.EscapeFormula(note)); return Ok(); }
}

// --- Flows that cross a method or a class (cross-file analysis) ---
namespace CrossMethodSamples
{
    public class CsvFormulaInjectionFlowController : Controller
    {
        private readonly ICsvFormulaInjectionService _csvFormulaInjectionService;

        // The request value is handed to a private method of the controller.
        public IActionResult ViaPrivateMethod(string input)
        {
            RunPrivate(input);
            return Ok();
        }

        private void RunPrivate(string value)
        {
            // ruleid: csharp-csv-formula-injection
            csv.WriteField(value);
        }

        // The request value is handed to an injected service, declared by its interface.
        public IActionResult ViaService(string input)
        {
            _csvFormulaInjectionService.Apply(input);
            return Ok();
        }

        // Two calls deep: controller -> service -> static helper.
        public IActionResult ViaTwoCalls(string input)
        {
            _csvFormulaInjectionService.Forward(input);
            return Ok();
        }

        // A helper that returns its argument keeps the taint.
        public IActionResult ViaIdentity(string input)
        {
            var same = Unchanged(input);
            // ruleid: csharp-csv-formula-injection
            csv.WriteField(same);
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
            // ok: csharp-csv-formula-injection
            csv.WriteField(constant);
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
            // ok: csharp-csv-formula-injection
            csv.WriteField(number);
        }

        // The record the service looked up is stored data, but the flow into the
        // lookup itself is followed.
        public IActionResult ViaLookup(string input)
        {
            var record = _csvFormulaInjectionService.FindRecord(input);
            // ok: csharp-csv-formula-injection
            csv.WriteField(record.Name);
            return Ok();
        }
    }

    public interface ICsvFormulaInjectionService
    {
        void Apply(string value);
        void Forward(string value);
        Record FindRecord(string key);
    }

    public class CsvFormulaInjectionService : ICsvFormulaInjectionService
    {
        public void Apply(string value)
        {
            // ruleid: csharp-csv-formula-injection
            csv.WriteField(value);
        }

        public void Forward(string value)
        {
            CsvFormulaInjectionHelper.Run(value);
        }

        public Record FindRecord(string key)
        {
            // ruleid: csharp-csv-formula-injection
            csv.WriteField(key);
            return new Record();
        }
    }

    public static class CsvFormulaInjectionHelper
    {
        public static void Run(string value)
        {
            // ruleid: csharp-csv-formula-injection
            csv.WriteField(value);
        }
    }
}
