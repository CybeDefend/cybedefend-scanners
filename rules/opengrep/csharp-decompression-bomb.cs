// Annotated test file for csharp-decompression-bomb. Deliberately vulnerable: do not run.
using System;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Threading.Tasks;
using ICSharpCode.SharpZipLib.GZip;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;

public class UploadController : Controller
{
    private const long Max = 10 * 1024 * 1024;

    [HttpPost]
    public IActionResult Gz()
    {
        using var gz = new GZipStream(Request.Body, CompressionMode.Decompress);
        var output = new MemoryStream();
        // ruleid: csharp-decompression-bomb
        gz.CopyTo(output);
        return Ok(output.Length);
    }

    public async Task<string> Text(Stream input)
    {
        using (var br = new BrotliStream(input, CompressionMode.Decompress))
        {
            // ruleid: csharp-decompression-bomb
            return await new StreamReader(br).ReadToEndAsync();
        }
    }

    public async Task ToFile(Stream input, Stream file)
    {
        await using var z = new ZLibStream(input, CompressionMode.Decompress, leaveOpen: false);
        // ruleid: csharp-decompression-bomb
        await z.CopyToAsync(file);
    }

    public string Inline(byte[] body)
    {
        // ruleid: csharp-decompression-bomb
        return new StreamReader(new DeflateStream(new MemoryStream(body), CompressionMode.Decompress)).ReadToEnd();
    }

    public void SharpZip(Stream input, Stream output)
    {
        using var gz = new GZipInputStream(input);
        // ruleid: csharp-decompression-bomb
        gz.CopyTo(output);
    }

    public void Entries(IFormFile upload, string dir)
    {
        using var archive = new ZipArchive(upload.OpenReadStream());
        foreach (var entry in archive.Entries)
        {
            using var s = entry.Open();
            using var f = System.IO.File.Create(Path.Combine(dir, Path.GetFileName(entry.FullName)));
            // ruleid: csharp-decompression-bomb
            s.CopyTo(f);
        }
    }

    public void ExtractEntries(IFormFile upload, string dir)
    {
        using var archive = new ZipArchive(upload.OpenReadStream());
        foreach (var entry in archive.Entries)
        {
            // ruleid: csharp-decompression-bomb
            entry.ExtractToFile(Path.Combine(dir, Path.GetFileName(entry.FullName)), true);
        }
    }

    public void ExtractAll(string zipPath, string dir)
    {
        // ruleid: csharp-decompression-bomb
        ZipFile.ExtractToDirectory(zipPath, dir);
    }

    public void ExtractArchive(ZipArchive archive, string dir)
    {
        // ruleid: csharp-decompression-bomb
        archive.ExtractToDirectory(dir);
    }

    public MemoryStream Bounded(byte[] compressed)
    {
        using var gzip = new GZipStream(new MemoryStream(compressed), CompressionMode.Decompress);
        var output = new MemoryStream();
        var buffer = new byte[81920];
        long total = 0;
        int read;
        // ok: csharp-decompression-bomb
        while ((read = gzip.Read(buffer, 0, buffer.Length)) > 0)
        {
            total += read;
            if (total > Max) throw new InvalidDataException("too large");
            output.Write(buffer, 0, read);
        }
        return output;
    }

    public void CheckedEntries(ZipArchive archive, string dir)
    {
        foreach (var entry in archive.Entries)
        {
            if (entry.Length > Max) throw new InvalidDataException("entry too large");
            using var s = entry.Open();
            using var f = System.IO.File.Create(Path.Combine(dir, Path.GetFileName(entry.FullName)));
            // ok: csharp-decompression-bomb
            s.CopyTo(f);
        }
    }

    public void CheckedExtract(ZipArchive archive, string dir)
    {
        foreach (var entry in archive.Entries)
        {
            if (entry.Length > Max)
            {
                continue;
            }
            // ok: csharp-decompression-bomb
            entry.ExtractToFile(Path.Combine(dir, Path.GetFileName(entry.FullName)));
        }
    }

    public byte[] Compress(byte[] data)
    {
        var output = new MemoryStream();
        using (var gz = new GZipStream(output, CompressionLevel.Optimal))
        {
            // ok: csharp-decompression-bomb
            new MemoryStream(data).CopyTo(gz);
        }
        return output.ToArray();
    }

    public void CompressMode(Stream input, Stream output)
    {
        using var gz = new GZipStream(output, CompressionMode.Compress);
        // ok: csharp-decompression-bomb
        input.CopyTo(gz);
    }

    public string Embedded()
    {
        using var gz = new GZipStream(Assembly.GetExecutingAssembly().GetManifestResourceStream("data.gz"), CompressionMode.Decompress);
        // ok: csharp-decompression-bomb
        return new StreamReader(gz).ReadToEnd();
    }

    public void Plain(Stream input, Stream output)
    {
        // ok: csharp-decompression-bomb
        input.CopyTo(output);
    }
}

// ---- Adversarial cases ----
public class Adv5DecompressionBombController : Controller
{
  private readonly HttpClient _client; private readonly HttpClient http; private readonly IHttpClientFactory _factory;
  private readonly SqlConnection _conn; private readonly AppDb _db; private readonly IConfiguration _cfg;
  private static readonly string[] Allowed = { "name", "date" };
  private static readonly HashSet<string> Blocked = new() { "x" };
  void Adv5Bomb1(Stream body) {
    // ruleid: csharp-decompression-bomb
    using var gz = new GZipStream(body, CompressionMode.Decompress); using var ms = new MemoryStream(); gz.CopyTo(ms); }
  void Adv5Bomb2(ZipArchive zip, string dir) {
    // ruleid: csharp-decompression-bomb
    zip.ExtractToDirectory(dir); }
}
