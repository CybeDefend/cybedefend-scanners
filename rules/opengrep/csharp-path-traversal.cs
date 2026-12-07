// Annotated test file for csharp-path-traversal. Deliberately vulnerable: do not run.
using System;
using System.IO;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;

namespace Samples
{
    public class FilesController : Controller
    {
        private const string Root = "/srv/uploads";

        public IActionResult Download(string fileName)
        {
            var path = Path.Combine(Root, fileName);
            // ruleid: csharp-path-traversal
            var bytes = System.IO.File.ReadAllBytes(path);
            return File(bytes, "application/octet-stream");
        }

        public IActionResult Physical([FromQuery] string name)
        {
            // ruleid: csharp-path-traversal
            return PhysicalFile(Path.Combine(Root, name), "application/pdf");
        }

        [HttpPost]
        public IActionResult Upload(IFormFile file)
        {
            var target = Path.Combine(Root, file.FileName);
            // ruleid: csharp-path-traversal
            using var stream = new FileStream(target, FileMode.Create);
            file.CopyTo(stream);
            return Ok();
        }

        public IActionResult Remove()
        {
            string p = Request.Query["path"];
            // ruleid: csharp-path-traversal
            System.IO.File.Delete(Root + "/" + p);
            return Ok();
        }

        public IActionResult ListDir(string folder)
        {
            // ruleid: csharp-path-traversal
            var files = Directory.GetFiles(Path.Combine(Root, folder));
            return Ok(files);
        }

        public IActionResult Write(string name, string content)
        {
            // ruleid: csharp-path-traversal
            System.IO.File.WriteAllText($"/srv/notes/{name}.txt", content);
            return Ok();
        }

        public IActionResult FileNameOnly(string fileName)
        {
            var safe = Path.GetFileName(fileName);
            // ok: csharp-path-traversal
            var bytes = System.IO.File.ReadAllBytes(Path.Combine(Root, safe));
            return File(bytes, "application/octet-stream");
        }

        public IActionResult Checked(string fileName)
        {
            var full = Path.GetFullPath(Path.Combine(Root, fileName));
            if (!full.StartsWith(Root + Path.DirectorySeparatorChar, StringComparison.Ordinal))
            {
                return BadRequest();
            }
            // ok: csharp-path-traversal
            return PhysicalFile(full, "application/octet-stream");
        }

        public IActionResult DotDot(string name)
        {
            if (name.Contains(".."))
            {
                return BadRequest();
            }
            // ok: csharp-path-traversal
            return Ok(System.IO.File.ReadAllText(Path.Combine(Root, name)));
        }

        public IActionResult ById(Guid id)
        {
            // ok: csharp-path-traversal
            return Ok(System.IO.File.ReadAllText(Path.Combine(Root, id + ".json")));
        }

        [HttpPost]
        public IActionResult UploadRenamed(IFormFile file)
        {
            var stored = Path.Combine(Root, Path.GetRandomFileName());
            // ok: csharp-path-traversal
            using var stream = new FileStream(stored, FileMode.Create);
            file.CopyTo(stream);
            return Ok();
        }

        public async Task<IActionResult> Subtitle(Guid itemId, string mediaSourceId)
        {
            // The path comes back from the application's own lookup, keyed by the request values.
            var subtitlePath = await GetSubtitlePath(itemId, mediaSourceId).ConfigureAwait(false);
            // ok: csharp-path-traversal
            return PhysicalFile(subtitlePath, "text/vtt");
        }

        public IActionResult FromService(string id)
        {
            var path = _mediaService.GetLocalPath(id);
            // ok: csharp-path-traversal
            return PhysicalFile(path, "video/mp4");
        }

        public async Task<IActionResult> FormFile()
        {
            var form = await Request.ReadFormAsync();
            var upload = form.Files[0];
            // ruleid: csharp-path-traversal
            using var stream = System.IO.File.Create(Path.Combine(Root, upload.FileName));
            return Ok();
        }

        public IActionResult Content(string text)
        {
            // The request value is the file content, not the path.
            // ok: csharp-path-traversal
            System.IO.File.WriteAllText("/srv/notes/latest.txt", text);
            return Ok();
        }
    }

    public class Storage
    {
        public string Load(string relative)
        {
            // Not request data in this method.
            // ok: csharp-path-traversal
            return File.ReadAllText(Path.Combine("/srv/data", relative));
        }
    }

    public class DownloadModel : PageModel
    {
        [BindProperty(SupportsGet = true)]
        public string FileName { get; set; }

        public string Folder { get; set; } = "/srv/files";

        public IActionResult OnGet()
        {
            // ruleid: csharp-path-traversal
            var bytes = System.IO.File.ReadAllBytes(Path.Combine(Folder, FileName));
            // ok: csharp-path-traversal
            var safe = System.IO.File.ReadAllBytes(Path.Combine(Folder, Path.GetFileName(FileName)));
            return File(bytes, "application/octet-stream");
        }
    }

    public static class FileEndpoints
    {
        public static void Map(WebApplication app)
        {
            app.MapDelete("/files/{name}", ([FromRoute] string name) =>
            {
                // ruleid: csharp-path-traversal
                System.IO.File.Delete(Path.Combine("/srv/files", name));
            });
        }
    }
}

// ---- Adversarial cases ----
public class Adv5PathTraversalController : Controller
{
  private readonly HttpClient _client; private readonly HttpClient http; private readonly IHttpClientFactory _factory;
  private readonly SqlConnection _conn; private readonly AppDb _db; private readonly IConfiguration _cfg;
  private static readonly string[] Allowed = { "name", "date" };
  private static readonly HashSet<string> Blocked = new() { "x" };
  [HttpGet] public IActionResult Adv5Path1(string file) {
    // ruleid: csharp-path-traversal
    return Ok(System.IO.File.ReadAllText(Path.Combine("/data", file))); }
  [HttpGet] public IActionResult Adv5Path2(string file) {
    // ok: csharp-path-traversal
    return Ok(System.IO.File.ReadAllText(Path.Combine("/data", Path.GetFileName(file)))); }
  [HttpGet] public IActionResult Adv5Path3(string file) {
    var full = Path.GetFullPath(Path.Combine("/data", file));
    if (!full.StartsWith("/data/")) return BadRequest();
    // ok: csharp-path-traversal
    return Ok(System.IO.File.ReadAllText(full)); }
  [HttpGet] public IActionResult Adv5Path4(string file) {
    // ruleid: csharp-path-traversal
    using var r = new StreamReader("/data/" + file); return Ok(r.ReadToEnd()); }
  [HttpGet] public IActionResult Adv5Path5(string file) {
    // ruleid: csharp-path-traversal
    return PhysicalFile(Path.Combine("/data", file), "application/octet-stream"); }
  [HttpPost] public async Task<IActionResult> Adv5Path6(IFormFile upload) {
    var dest = Path.Combine("/uploads", upload.FileName);
    // ruleid: csharp-path-traversal
    using var fs = new FileStream(dest, FileMode.Create); await upload.CopyToAsync(fs); return Ok(); }
  [HttpPost] public async Task<IActionResult> Adv5Path7(IFormFile upload) {
    var dest = Path.Combine("/uploads", Path.GetRandomFileName());
    // ok: csharp-path-traversal
    using var fs = new FileStream(dest, FileMode.Create); await upload.CopyToAsync(fs); return Ok(); }
  [HttpGet] public IActionResult Adv5Path8(string file) {
    var root = Path.GetFullPath("/data"); var full = Path.GetFullPath(Path.Combine(root, file));
    if (Path.GetRelativePath(root, full).StartsWith("..")) return Forbid();
    // ok: csharp-path-traversal
    return Ok(System.IO.File.ReadAllBytes(full)); }
  [HttpGet] public IActionResult Adv5Path9(string file) {
    // ruleid: csharp-path-traversal
    System.IO.File.Delete("/data/" + file); return Ok(); }
  [HttpGet] public IActionResult Adv5Path10(Guid id) {
    // ok: csharp-path-traversal
    return Ok(System.IO.File.ReadAllText(Path.Combine("/data", id + ".json"))); }
  [HttpGet] public IActionResult Adv5Path11(string file) {
    // ruleid: csharp-path-traversal
    var fi = new FileInfo(Path.Combine("/data", file)); return Ok(fi.OpenRead()); }
  [HttpGet] public IActionResult Adv5Path12(string file) {
    if (file.Contains("..")) return BadRequest();
    // ok: csharp-path-traversal
    return Ok(System.IO.File.ReadAllText(Path.Combine("/data", file))); }
  public IActionResult Adv5F1(string name) {
    var root = Path.GetFullPath("/data"); var full = Path.GetFullPath(Path.Combine(root, name));
    if (name == null || !full.StartsWith(root + Path.DirectorySeparatorChar)) return NotFound();
    // ok: csharp-path-traversal
    return Ok(System.IO.File.ReadAllText(full)); }
  public IActionResult Adv5F2(string name) {
    var root = Path.GetFullPath("/data"); var full = Path.GetFullPath(Path.Combine(root, name));
    // ok: csharp-path-traversal
    if (System.IO.File.Exists(full) && full.StartsWith(root)) { return Ok(System.IO.File.ReadAllText(full)); }
    return NotFound(); }
  public IActionResult Adv5F3(string name) {
    var root = Path.GetFullPath("/data"); var full = Path.GetFullPath(Path.Combine(root, name));
    if (Path.GetRelativePath(root, full).StartsWith("..")) return Forbid();
    // ok: csharp-path-traversal
    return Ok(System.IO.File.ReadAllBytes(full)); }
  public IActionResult Adv5F4(string name) {
    var root = Path.GetFullPath("/data"); var full = Path.GetFullPath(Path.Combine(root, name));
    // ruleid: csharp-path-traversal
    return Ok(System.IO.File.ReadAllBytes(full)); }
  public IActionResult Adv5F5(string name) {
    // ok: csharp-path-traversal
    using var r = new StreamReader(Request.Body); return Ok(r.ReadToEnd()); }
  public IActionResult Adv5F6(IFormFile f) {
    // ok: csharp-path-traversal
    using var r = new StreamReader(f.OpenReadStream()); return Ok(r.ReadToEnd()); }
  public IActionResult Adv5F7(string name) {
    // ruleid: csharp-path-traversal
    using var w = new StreamWriter(Path.Combine("/logs", name + ".log")); w.Write("x"); return Ok(); }
  public IActionResult Adv5F8(string name) {
    if (name.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0) return BadRequest();
    // ok: csharp-path-traversal
    return Ok(System.IO.File.ReadAllText(Path.Combine("/data", name))); }
  public IActionResult Adv5F9(string name) {
    if (!System.Text.RegularExpressions.Regex.IsMatch(name, "^[a-z0-9]+$")) return BadRequest();
    // ok: csharp-path-traversal
    return Ok(System.IO.File.ReadAllText(Path.Combine("/data", name))); }
}
