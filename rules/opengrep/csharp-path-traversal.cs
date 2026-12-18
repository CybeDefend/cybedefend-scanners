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

// --- Flows that cross a method or a class (cross-file analysis) ---
namespace CrossMethodSamples
{
    public class PathTraversalFlowController : Controller
    {
        private readonly IPathTraversalService _pathTraversalService;

        // The request value is handed to a private method of the controller.
        public IActionResult ViaPrivateMethod(string input)
        {
            RunPrivate(input);
            return Ok();
        }

        private void RunPrivate(string value)
        {
            // ruleid: csharp-path-traversal
            var bytes = System.IO.File.ReadAllBytes(Path.Combine("/srv/uploads", value));
        }

        // The request value is handed to an injected service, declared by its interface.
        public IActionResult ViaService(string input)
        {
            _pathTraversalService.Apply(input);
            return Ok();
        }

        // Two calls deep: controller -> service -> static helper.
        public IActionResult ViaTwoCalls(string input)
        {
            _pathTraversalService.Forward(input);
            return Ok();
        }

        // A helper that returns its argument keeps the taint.
        public IActionResult ViaIdentity(string input)
        {
            var same = Unchanged(input);
            // ruleid: csharp-path-traversal
            var bytes = System.IO.File.ReadAllBytes(Path.Combine("/srv/uploads", same));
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
            // ok: csharp-path-traversal
            var bytes = System.IO.File.ReadAllBytes(Path.Combine("/srv/uploads", constant));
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
            // ok: csharp-path-traversal
            var bytes = System.IO.File.ReadAllBytes(Path.Combine("/srv/uploads", number));
        }

        // The record the service looked up is stored data, but the flow into the
        // lookup itself is followed.
        public IActionResult ViaLookup(string input)
        {
            var record = _pathTraversalService.FindRecord(input);
            // ok: csharp-path-traversal
            var bytes = System.IO.File.ReadAllBytes(Path.Combine("/srv/uploads", record.Name));
            return Ok();
        }
    }

    public interface IPathTraversalService
    {
        void Apply(string value);
        void Forward(string value);
        Record FindRecord(string key);
    }

    public class PathTraversalService : IPathTraversalService
    {
        public void Apply(string value)
        {
            // ruleid: csharp-path-traversal
            var bytes = System.IO.File.ReadAllBytes(Path.Combine("/srv/uploads", value));
        }

        public void Forward(string value)
        {
            PathTraversalHelper.Run(value);
        }

        public Record FindRecord(string key)
        {
            // ruleid: csharp-path-traversal
            var bytes = System.IO.File.ReadAllBytes(Path.Combine("/srv/uploads", key));
            return new Record();
        }
    }

    public static class PathTraversalHelper
    {
        public static void Run(string value)
        {
            // ruleid: csharp-path-traversal
            var bytes = System.IO.File.ReadAllBytes(Path.Combine("/srv/uploads", value));
        }
    }
}

// --- Sinks written with an object initializer: new T(args) { Property = value } ---
namespace ObjectInitializerSamples
{
    public class SegmentController : ControllerBase
    {
        private readonly IServerConfigurationManager _config;

        // The path goes to a static helper that returns the file result.
        [HttpGet("hls/{segmentId}/stream.mp3")]
        public ActionResult GetSegment([FromRoute, Required] string itemId, [FromRoute, Required] string segmentId)
        {
            var file = segmentId + Path.GetExtension(Request.Path);
            file = Path.Combine(_config.GetTranscodePath(), file);
            return SegmentFiles.GetStaticFileResult(file, "audio/mpeg", false, HttpContext);
        }

        // The folder of the full path is compared with the root before the call.
        [HttpGet("hls/{segmentId}/checked.mp3")]
        public ActionResult GetSegmentChecked([FromRoute, Required] string segmentId)
        {
            var file = segmentId + Path.GetExtension(Request.Path);
            var transcodePath = _config.GetTranscodePath();
            file = Path.GetFullPath(Path.Combine(transcodePath, file));
            var fileDir = Path.GetDirectoryName(file);
            if (string.IsNullOrEmpty(fileDir) || !fileDir.StartsWith(transcodePath))
            {
                return BadRequest("Invalid segment.");
            }

            return SegmentFiles.GetCheckedFileResult(file, "audio/mpeg");
        }

        [HttpGet("raw")]
        public ActionResult Raw(string name)
        {
            // ruleid: csharp-path-traversal
            var stream = new FileStream(Path.Combine(_config.GetTranscodePath(), name), FileMode.Open) { Position = 0 };
            return File(stream, "application/octet-stream");
        }

        [HttpGet("fixed")]
        public ActionResult Fixed()
        {
            // ok: csharp-path-traversal
            return new PhysicalFileResult(Path.Combine(_config.GetTranscodePath(), "index.m3u8"), "text/plain") { EnableRangeProcessing = true };
        }
    }

    public static class SegmentFiles
    {
        public static ActionResult GetCheckedFileResult(string path, string contentType)
        {
            // ok: csharp-path-traversal
            return new PhysicalFileResult(path, contentType) { EnableRangeProcessing = true };
        }

        public static ActionResult GetStaticFileResult(string path, string contentType, bool isHeadRequest, HttpContext httpContext)
        {
            httpContext.Response.ContentType = contentType;
            if (isHeadRequest)
            {
                return new NoContentResult();
            }

            // ruleid: csharp-path-traversal
            return new PhysicalFileResult(path, contentType) { EnableRangeProcessing = true };
        }
    }
}

// Known limit (Opengrep 2.1.0): a request value captured by a LINQ lambda
// does not taint the result of the query.
namespace LinqCaptureSamples
{
    public class ImageByNameController : ControllerBase
    {
        private readonly IServerApplicationPaths _paths;

        [HttpGet("General/{name}/{type}")]
        public ActionResult GetGeneralImage([FromRoute] string name, [FromRoute] string type)
        {
            var path = SupportedImageExtensions
                .Select(i => Path.Combine(_paths.GeneralPath, name, type + i))
                .FirstOrDefault(System.IO.File.Exists);
            if (path == null)
            {
                return NotFound();
            }

            // todoruleid: csharp-path-traversal
            return File(System.IO.File.OpenRead(path), "image/png");
        }
    }
}

// --- The called method cleans the value before it builds the path ---
namespace CleanedInCalleeSamples
{
    public class CollectionController : ControllerBase
    {
        private readonly CollectionStore _collections;
        private readonly PinStore _pins;

        [HttpPost("Collections")]
        public ActionResult Create([FromQuery] string name, [FromQuery] string user)
        {
            _collections.Create(name);
            _pins.Start(user);
            return NoContent();
        }
    }

    public class CollectionStore
    {
        private readonly IFileSystem _fileSystem;
        private readonly string _root;

        public void Create(string name)
        {
            var folderName = _fileSystem.GetValidFilename(name) + " [boxset]";
            var path = Path.Combine(_root, folderName);
            // ok: csharp-path-traversal
            Directory.CreateDirectory(path);
        }
    }

    public class PinStore
    {
        private readonly string _fileBase;

        public void Start(string enteredUsername)
        {
            var usernameHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(enteredUsername)));
            var pinFile = _fileBase + usernameHash + ".json";
            // ok: csharp-path-traversal
            using var stream = new FileStream(pinFile, FileMode.Create);
        }
    }
}

// Known false positive (Opengrep 2.1.0): the analysis taints the whole object
// built from a request DTO, so a field that holds a date is tainted too.
namespace WholeObjectSamples
{
    public class BackupController : ControllerBase
    {
        private readonly BackupService _backupService;

        [HttpPost("Create")]
        public ActionResult Create([FromBody] BackupOptionsDto backupOptions)
        {
            _backupService.CreateBackup(backupOptions);
            return NoContent();
        }
    }

    public class BackupService
    {
        private readonly string _backupFolder;

        public void CreateBackup(BackupOptionsDto backupOptions)
        {
            var manifest = new BackupManifest
            {
                DateCreated = DateTime.UtcNow,
                Options = Map(backupOptions)
            };
            var backupPath = Path.Combine(_backupFolder, $"backup-{manifest.DateCreated:yyyyMMddHHmmss}.zip");
            // todook: csharp-path-traversal
            var fileStream = File.OpenWrite(backupPath);
        }

        private static BackupOptions Map(BackupOptionsDto options)
        {
            return new BackupOptions { Database = options.Database };
        }
    }
}

// --- Uploads: the file name goes through a helper of the storage service ---
namespace UploadSamples
{
    public class AssetsController : ControllerBase
    {
        private readonly IAssetStore _store;

        [HttpPost("upload")]
        public async Task<IActionResult> Upload(ICollection<IFormFile> files)
        {
            foreach (var file in files)
            {
                await _store.UploadFormFile(file, "assets");
                await _store.UploadCleaned(file, "assets");
            }

            return Ok("Created");
        }
    }

    public interface IAssetStore
    {
        Task UploadFormFile(IFormFile file, string path);

        Task UploadCleaned(IFormFile file, string path);
    }

    public class AssetStore : IAssetStore
    {
        private readonly string _location;

        public async Task UploadFormFile(IFormFile file, string path)
        {
            var fileName = GetFileName(file.FileName);
            var filePath = Path.Combine(_location, path, fileName);
            // ruleid: csharp-path-traversal
            using (var fileStream = new FileStream(filePath, FileMode.Create))
            {
                await file.CopyToAsync(fileStream);
            }
        }

        public async Task UploadCleaned(IFormFile file, string path)
        {
            var fileName = GetCleanedName(file.FileName);
            var filePath = Path.Combine(_location, path, fileName);
            // ok: csharp-path-traversal
            using (var fileStream = new FileStream(filePath, FileMode.Create))
            {
                await file.CopyToAsync(fileStream);
            }
        }

        // The helper is named like Path.GetFileName but keeps the folders.
        private string GetFileName(string fileName)
        {
            if (fileName.StartsWith("mceclip0"))
            {
                fileName = fileName.Replace("mceclip0", "clip");
            }

            return fileName;
        }

        private string GetCleanedName(string fileName)
        {
            return fileName.SanitizeFileName();
        }
    }
}

// --- The path goes through the application's own I/O layer ---
namespace IoManagerSamples
{
    public sealed class LogsController : ApiController
    {
        private readonly IoManager _io;

        [HttpGet("logs/{path}")]
        public IActionResult GetLog(string path)
        {
            return Ok(_io.ReadAll(path));
        }

        [HttpGet("logs2/{path}")]
        public IActionResult GetLogResolved(string path)
        {
            return Ok(_io.ReadResolved(path));
        }
    }

    public class IoManager
    {
        public byte[] ReadAll(string path)
        {
            path = ResolvePath(path);
            // ruleid: csharp-path-traversal
            using var file = new FileStream(path, FileMode.Open, FileAccess.Read);
            return new byte[file.Length];
        }

        // The value returned by an expression-bodied method (=>) is
        // followed by the rule's propagator.
        public byte[] ReadResolved(string path)
        {
            path = ResolveFullPath(path);
            // ruleid: csharp-path-traversal
            using var file = new FileStream(path, FileMode.Open, FileAccess.Read);
            return new byte[file.Length];
        }

        public string ResolvePath(string path)
        {
            return Path.GetFullPath(path);
        }

        public string ResolveFullPath(string path) => Path.GetFullPath(path);
    }
}

// --- The service validates the identifier before it builds the path ---
namespace ValidatedInCalleeSamples
{
    public class PluginsController : ControllerBase
    {
        private readonly PluginManagement _plugins;

        [HttpPost("plugins/{pluginId}/install")]
        public IActionResult Install(string pluginId)
        {
            _plugins.Install(pluginId);
            _plugins.InstallUnchecked(pluginId);
            _plugins.ValidateCachePath(pluginId);
            return NoContent();
        }
    }

    public class PluginManagement
    {
        private readonly string _pluginDir;

        public void Install(string identifier)
        {
            identifier = ValidateIdentifier(identifier);
            // ok: csharp-path-traversal
            File.Delete(Path.Combine(_pluginDir, identifier + ".json"));
        }

        public void InstallUnchecked(string identifier)
        {
            // ruleid: csharp-path-traversal
            File.Delete(Path.Combine(_pluginDir, identifier + ".json"));
        }

        // A validator called as a statement: the flow into it is followed.
        public void ValidateCachePath(string newPath)
        {
            var file = Path.Combine(newPath, Guid.NewGuid().ToString());
            // ruleid: csharp-path-traversal
            File.WriteAllText(file, string.Empty);
        }

        private string ValidateIdentifier(string identifier)
        {
            if (!IsValidIdentifier(identifier))
            {
                throw new ArgumentException("Invalid plugin identifier.");
            }

            return identifier;
        }
    }
}

// --- Uploads filtered on their file name before the service stores them ---
namespace FilteredUploadSamples
{
    public class PluginUploadController : Controller
    {
        private readonly PluginStore _store;

        [HttpPost("upload")]
        public async Task<IActionResult> UploadPlugin(List<IFormFile> files)
        {
            foreach (var formFile in files.Where(file => file.Length > 0).Where(file => file.FileName.IsValidFileName()))
            {
                await _store.Save(formFile);
            }

            foreach (var formFile in files.Where(file => file.Length > 0))
            {
                await _store.SaveRaw(formFile);
            }

            _store.Remove(Request.Form["plugin"]);
            _store.RemoveRaw(Request.Form["plugin"]);

            return Ok();
        }
    }

    public class PluginStore
    {
        private readonly string _pluginDir;

        public async Task Save(IFormFile plugin)
        {
            var filedest = Path.Combine(_pluginDir, plugin.FileName);
            // ok: csharp-path-traversal
            await using var stream = new FileStream(filedest, FileMode.Create);
            await plugin.CopyToAsync(stream);
        }

        // The name goes through a guard that throws when it is not a plain name.
        public void Remove(string pluginName)
        {
            AssertSafeName(_pluginDir, pluginName);
            var pluginFile = Path.Join(_pluginDir, pluginName + ".plugin");
            // ok: csharp-path-traversal
            File.Delete(pluginFile);
        }

        public void RemoveRaw(string pluginName)
        {
            var pluginFile = Path.Join(_pluginDir, pluginName + ".plugin");
            // ruleid: csharp-path-traversal
            File.Delete(pluginFile);
        }

        public async Task SaveRaw(IFormFile plugin)
        {
            var filedest = Path.Combine(_pluginDir, plugin.FileName);
            // ruleid: csharp-path-traversal
            await using var stream = new FileStream(filedest, FileMode.Create);
            await plugin.CopyToAsync(stream);
        }
    }
}

// --- The record comes from a singleton looked up by key ---
namespace SingletonLookupSamples
{
    public class CssEditorController : ApiController
    {
        [HttpPost]
        public HttpResponseMessage UpdateStyleSheet(UpdateCssRequest request)
        {
            PortalInfo objPortal = PortalController.Instance.GetPortal(request.PortalId);
            var uploadDirectory = objPortal.HomeDirectoryMapPath;
            // ok: csharp-path-traversal
            File.SetAttributes(uploadDirectory + "portal.css", FileAttributes.Normal);

            // ruleid: csharp-path-traversal
            File.SetAttributes(request.Folder + "portal.css", FileAttributes.Normal);
            return this.Request.CreateResponse(HttpStatusCode.OK);
        }
    }
}

// --- A path that goes through a one-line helper of the same class ---
public class ExpressionBodiedPathController : Controller
{
    private readonly string _root = "/srv/files";

    public IActionResult Read(string name)
    {
        var path = ResolvePath(name);
        // ruleid: csharp-path-traversal
        return Ok(System.IO.File.ReadAllBytes(path));
    }

    public IActionResult ReadSafe(string name)
    {
        var path = ResolveFileName(name);
        // ok: csharp-path-traversal
        return Ok(System.IO.File.ReadAllBytes(path));
    }

    public IActionResult ReadThis(string name)
    {
        var path = this.ResolvePath(name);
        // ruleid: csharp-path-traversal
        return Ok(System.IO.File.ReadAllBytes(path));
    }

    public IActionResult ReadThisSafe(string name)
    {
        var path = this.ResolveFileName(name);
        // ok: csharp-path-traversal
        return Ok(System.IO.File.ReadAllBytes(path));
    }

    private string ResolvePath(string name) => Path.GetFullPath(Path.Combine(_root, name));

    private string ResolveFileName(string name) => Path.Combine(_root, Path.GetFileName(name));
}

// --- A file name made of a formatted date: nothing of the request is in it ---
public class BackupNameController : Controller
{
    private readonly string _folder = "/srv/backups";

    public IActionResult Create([FromBody] BackupRequest request)
    {
        var manifest = new BackupManifest { IncludeDatabase = request.IncludeDatabase, Created = DateTime.UtcNow };
        var path = Path.Combine(_folder, $"backup-{manifest.Created.ToLocalTime():yyyyMMddHHmmss}.zip");
        // ok: csharp-path-traversal
        System.IO.File.Delete(path);
        var named = Path.Combine(_folder, request.Name);
        // ruleid: csharp-path-traversal
        System.IO.File.Delete(named);
        return Ok();
    }
}

public class BackupRequest { public bool IncludeDatabase { get; set; } public string Name { get; set; } }
public class BackupManifest { public bool IncludeDatabase { get; set; } public DateTime Created { get; set; } }

// --- A name refused unless it is its own file name (tgstation-server CVE-2020-16136 fix) ---
public class LogDownloadController : Controller
{
    private readonly string _logs = "/var/log/app";

    public IActionResult GetLog(string path)
    {
        var fullPath = Path.Combine(_logs, path);
        // ruleid: csharp-path-traversal
        return Ok(System.IO.File.ReadAllBytes(fullPath));
    }

    public IActionResult GetLogGuarded(string path)
    {
        var sanitizedPath = Path.GetFileName(path);
        if (path != sanitizedPath)
            return Forbid();

        var fullPath = Path.Combine(_logs, path);
        // ok: csharp-path-traversal
        return Ok(System.IO.File.ReadAllBytes(fullPath));
    }

    public IActionResult GetLogNameOnlyComputed(string path)
    {
        // The file name is computed but never compared: the path is still used whole.
        var sanitizedPath = Path.GetFileName(path);
        var fullPath = Path.Combine(_logs, path);
        // ruleid: csharp-path-traversal
        return Ok(System.IO.File.ReadAllBytes(fullPath));
    }
}

// --- A parameter typed Guid or int cannot carry a path (bitwarden server false positives) ---
public class LicenseController : Controller
{
    private readonly LicenseStore _store = new LicenseStore();

    public IActionResult Read([FromBody] LicenseRequest request)
    {
        _store.ReadById(request.OrganizationId);
        _store.ReadByName(request.FileName);
        return Ok();
    }
}

public class LicenseRequest { public Guid OrganizationId { get; set; } public string FileName { get; set; } }

public class LicenseStore
{
    public void ReadById(Guid organizationId)
    {
        // ok: csharp-path-traversal
        using var fs = File.OpenRead(Path.Combine("/etc/licenses", $"{organizationId}.json"));
    }

    public void ReadByName(string fileName)
    {
        // ruleid: csharp-path-traversal
        using var fs = File.OpenRead(Path.Combine("/etc/licenses", fileName));
    }
}

// --- [BindNever]: a parameter the model binder never fills from the request ---
public class AccountLicenseController : Controller
{
    public IActionResult Upload([BindNever] AccountUser user, string fileName)
    {
        // ok: csharp-path-traversal
        System.IO.File.Delete(Path.Combine("/etc/licenses", user.Folder));
        // ruleid: csharp-path-traversal
        System.IO.File.Delete(Path.Combine("/etc/licenses", fileName));
        return Ok();
    }
}

public class AccountUser { public string Folder { get; set; } }

// --- A containment test that leaves the action when the path is outside ---
public class CoverUploadController : Controller
{
    private readonly string _tempDirectory = "/var/app/temp";

    public IActionResult GetCover(string filename)
    {
        if (!IsPathWithinDirectory(_tempDirectory, filename)) return BadRequest();
        var path = Path.Join(_tempDirectory, filename);
        // ok: csharp-path-traversal
        return PhysicalFile(path, "image/png");
    }

    public IActionResult GetCoverLogged(string filename)
    {
        var inside = IsPathWithinDirectory(_tempDirectory, filename);
        Console.WriteLine(inside);
        var path = Path.Join(_tempDirectory, filename);
        // ruleid: csharp-path-traversal
        return PhysicalFile(path, "image/png");
    }

    private static bool IsPathWithinDirectory(string root, string name)
    {
        var full = Path.GetFullPath(Path.Join(root, name));
        return full.StartsWith(Path.GetFullPath(root) + Path.DirectorySeparatorChar);
    }
}

// --- Request sources of handlers, hubs and RPC services ---
public class DownloadHandler : IHttpHandler
{
    public bool IsReusable => false;

    public void ProcessRequest(HttpContext context)
    {
        var request = context.Request;
        var name = request.QueryString["file"];
        // ruleid: csharp-path-traversal
        context.Response.WriteFile(System.IO.File.ReadAllText("/srv/files/" + name));
        var mode = request.HttpMethod;
        // ok: csharp-path-traversal
        System.IO.File.ReadAllText("/srv/files/" + mode);
    }
}

public class LegacyFilesController : System.Web.Mvc.Controller
{
    public string Read(HttpRequestBase req)
    {
        // ruleid: csharp-path-traversal
        return System.IO.File.ReadAllText("/srv/files/" + req.QueryString["f"]);
    }
}

public class FilesHub : Hub
{
    public string Read(string name)
    {
        // ruleid: csharp-path-traversal
        return System.IO.File.ReadAllText(Path.Combine("/srv/files", name));
    }

    public string ReadById(int id)
    {
        // ok: csharp-path-traversal
        return System.IO.File.ReadAllText(Path.Combine("/srv/files", id + ".txt"));
    }
}

public class TypedFilesHub : Hub<IFilesClient>
{
    public async Task Send(string name)
    {
        // ruleid: csharp-path-traversal
        await Clients.All.Receive(System.IO.File.ReadAllText(Path.Combine("/srv/files", name)));
    }
}

public class FileStoreService : FileStore.FileStoreBase
{
    public override Task<FileReply> Read(FileRequest request, ServerCallContext context)
    {
        // ruleid: csharp-path-traversal
        var text = System.IO.File.ReadAllText(Path.Combine("/srv/files", request.Name));
        return Task.FromResult(new FileReply { Text = text });
    }

    private string Local(string name)
    {
        // ok: csharp-path-traversal
        return System.IO.File.ReadAllText(Path.Combine("/srv/files", "fixed.txt"));
    }
}

public static class StaticMinimalApi
{
    public static void Map(WebApplication app)
    {
        app.MapGet("/static/{name}", static (string name) =>
            // ruleid: csharp-path-traversal
            Results.Text(System.IO.File.ReadAllText(Path.Combine("/srv/files", name))));
    }
}

// --- Only the name of a path is read: no file is opened ---
public class NameOnlyController : Controller
{
    public IActionResult Name(string path)
    {
        // ok: csharp-path-traversal
        var name = new FileInfo(path).Name;
        // ok: csharp-path-traversal
        var ext = new FileInfo(path).Extension;
        return Ok(name + ext);
    }

    public IActionResult Remove(string path)
    {
        // ruleid: csharp-path-traversal
        new FileInfo(path).Delete();
        return Ok();
    }
}

// --- Checks of the application on a field of the request body ---
public class CblFileRequest { public string FileName { get; set; } }

public class CblFilesController : Controller
{
    private readonly IUnitOfWork unitOfWork;
    private const string Folder = "/srv/cbl";

    public IActionResult Revalidate([FromBody] CblFileRequest dto)
    {
        if (!IsPathWithinDirectory(Folder, dto.FileName)) return BadRequest();
        var fullPath = Path.Join(Folder, dto.FileName);
        // ok: csharp-path-traversal
        return Ok(System.IO.File.ReadAllText(fullPath));
    }

    public IActionResult RevalidateUnchecked([FromBody] CblFileRequest dto)
    {
        var fullPath = Path.Join(Folder, dto.FileName);
        // ruleid: csharp-path-traversal
        return Ok(System.IO.File.ReadAllText(fullPath));
    }

    public async Task<IActionResult> Save(IFormFile cblFile)
    {
        var filename = cblFile.FileName;
        var invalid = await ValidateCblFileNameAsync(filename);
        if (invalid != null) return invalid;
        // ok: csharp-path-traversal
        await using var stream = System.IO.File.Create(Path.Join(Folder, filename));
        return Ok();
    }

    public async Task<IActionResult> SaveUnchecked(IFormFile cblFile)
    {
        var filename = cblFile.FileName;
        var invalid = await LogUploadAsync(filename);
        // ruleid: csharp-path-traversal
        await using var stream = System.IO.File.Create(Path.Join(Folder, filename));
        return Ok();
    }

    public async Task<IActionResult> Send(List<int> chapterIds)
    {
        var files = await unitOfWork.ChapterRepository.GetFilesForChaptersAsync(chapterIds);
        foreach (var f in files)
        {
            // ok: csharp-path-traversal
            using var s = System.IO.File.OpenRead(f.FilePath);
        }
        return Ok();
    }

    public IActionResult Publisher(string publisherName)
    {
        var name = ImageWriter.Write("/srv/covers", publisherName + ".png");
        // ok: csharp-path-traversal
        return PhysicalFile(Path.Join("/srv/covers", name), "image/png");
    }

    private async Task<IActionResult?> ValidateCblFileNameAsync(string filename) => null;
    private Task<IActionResult?> LogUploadAsync(string filename) => Task.FromResult<IActionResult?>(null);
    private bool IsPathWithinDirectory(string root, string name) => true;
}

public static class ImageWriter
{
    public static string Write(string directory, string fileName)
    {
        EnsureInsideFolder(directory, fileName);
        return fileName;
    }

    private static void EnsureInsideFolder(string directory, string fileName)
    {
        var full = Path.GetFullPath(Path.Join(directory, fileName));
        if (!full.StartsWith(Path.GetFullPath(directory) + Path.DirectorySeparatorChar)) throw new IOException("outside");
    }
}

// --- A validator of another field does not clear the path ---
public class InstanceCreateRequest { public string Path { get; set; } public string Cron { get; set; } }

public class InstancesController : Controller
{
    public IActionResult Create([FromBody] InstanceCreateRequest model)
    {
        IActionResult? earlyOut = ValidateCronSetting(model);
        if (earlyOut != null)
            return earlyOut;
        // ruleid: csharp-path-traversal
        Directory.CreateDirectory(model.Path);
        return Ok();
    }

    private IActionResult? ValidateCronSetting(InstanceCreateRequest model) => null;
}

// ABP application services: every public method is an HTTP endpoint.
public class BlogFileAppService : ApplicationService, IBlogFileAppService
{
    public virtual Task<string> GetAsync(string name)
    {
        // ruleid: csharp-path-traversal
        return Task.FromResult(System.IO.File.ReadAllText(Path.Combine("/srv/blobs", name)));
    }

    public virtual Task<string> GetByIdAsync(Guid id)
    {
        // ok: csharp-path-traversal
        return Task.FromResult(System.IO.File.ReadAllText(Path.Combine("/srv/blobs", id.ToString("N"))));
    }

    [RemoteService(false)]
    public virtual Task<string> ReadInternalAsync(string name)
    {
        // ok: csharp-path-traversal
        return Task.FromResult(System.IO.File.ReadAllText(Path.Combine("/srv/blobs", name)));
    }
}

// A module's own base class: only its I...AppService interface marks the
// service, and recognising it by that name costs too much time.
public class MediaAppService : BloggingAppServiceBase, IMediaAppService
{
    public virtual Task<string> ReadAsync(MediaInput input)
    {
        // todoruleid: csharp-path-traversal
        return Task.FromResult(System.IO.File.ReadAllText(Path.Combine("/srv/media", input.FileName)));
    }
}

[RemoteService(IsEnabled = false)]
public class InternalMediaAppService : ApplicationService, IInternalMediaAppService
{
    public virtual Task<string> ReadAsync(string name)
    {
        // ok: csharp-path-traversal
        return Task.FromResult(System.IO.File.ReadAllText(Path.Combine("/srv/media", name)));
    }
}

// A class of the same shape whose interface is not an application service.
public class MediaReader : MediaReaderBase, IMediaReader
{
    public virtual Task<string> ReadAsync(string name)
    {
        // ok: csharp-path-traversal
        return Task.FromResult(System.IO.File.ReadAllText(Path.Combine("/srv/media", name)));
    }
}
