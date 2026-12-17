// Annotated test file for csharp-zip-slip. Deliberately vulnerable: do not run.
using System;
using System.IO;
using System.IO.Compression;
using System.Formats.Tar;

public class Importer
{
    public void Extract(string zipPath, string target)
    {
        using var archive = ZipFile.OpenRead(zipPath);
        foreach (var entry in archive.Entries)
        {
            var dest = Path.Combine(target, entry.FullName);
            // ruleid: csharp-zip-slip
            entry.ExtractToFile(dest, true);
        }
    }

    public void ExtractStream(ZipArchive archive, string target)
    {
        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            string path = target + "/" + entry.FullName;
            // ruleid: csharp-zip-slip
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            if (entry.FullName.EndsWith("/"))
            {
                // ruleid: csharp-zip-slip
                Directory.CreateDirectory(path);
                continue;
            }
            // ruleid: csharp-zip-slip
            using var output = File.Create(path);
            entry.Open().CopyTo(output);
        }
    }

    public void Tar(Stream s, string target)
    {
        using var reader = new TarReader(s);
        TarEntry e;
        while ((e = reader.GetNextEntry()) != null)
        {
            // ruleid: csharp-zip-slip
            using var fs = new FileStream(Path.Join(target, e.Name), FileMode.Create);
            e.DataStream?.CopyTo(fs);
        }
    }

    public void Checked(string zipPath, string target)
    {
        var fullTarget = Path.GetFullPath(target + Path.DirectorySeparatorChar);
        using var archive = ZipFile.OpenRead(zipPath);
        foreach (var entry in archive.Entries)
        {
            var dest = Path.GetFullPath(Path.Combine(target, entry.FullName));
            if (!dest.StartsWith(fullTarget, StringComparison.Ordinal))
                throw new IOException("entry outside target");
            // ok: csharp-zip-slip
            entry.ExtractToFile(dest, true);
        }
    }

    public void FileNameOnly(string zipPath, string target)
    {
        using var archive = ZipFile.OpenRead(zipPath);
        foreach (var entry in archive.Entries)
        {
            // ok: csharp-zip-slip
            entry.ExtractToFile(Path.Combine(target, Path.GetFileName(entry.FullName)), true);
        }
    }

    public void Builtin(string zipPath, string target)
    {
        // ok: csharp-zip-slip
        ZipFile.ExtractToDirectory(zipPath, target);
    }

    public void Fixed(ZipArchive archive, string target)
    {
        foreach (var entry in archive.Entries)
        {
            // ok: csharp-zip-slip
            entry.ExtractToFile(Path.Combine(target, Guid.NewGuid().ToString("N")), true);
        }
    }
}

public class Restore
{
    public void CopyDirectory(ZipArchive zipArchive, string source, string target)
    {
        var fullTargetRoot = Path.GetFullPath(target) + Path.DirectorySeparatorChar;
        foreach (var item in zipArchive.Entries)
        {
            var targetPath = Path.GetFullPath(Path.Combine(target, Path.GetRelativePath(source, item.FullName)));
            if (!targetPath.StartsWith(fullTargetRoot, StringComparison.Ordinal)
                || Path.EndsInDirectorySeparator(item.FullName))
            {
                continue;
            }
            // ok: csharp-zip-slip
            Directory.CreateDirectory(Path.GetDirectoryName(targetPath)!);
            // ok: csharp-zip-slip
            Directory.CreateDirectory(Path.GetDirectoryName(targetPath));
            // ok: csharp-zip-slip
            item.ExtractToFile(targetPath, overwrite: true);
        }
    }
}

public class NameOnly
{
    public void Flat(ZipArchive archive, string target)
    {
        foreach (var entry in archive.Entries)
        {
            // ZipArchiveEntry.Name is the last segment of the entry name, without directories.
            // ok: csharp-zip-slip
            entry.ExtractToFile(Path.Combine(target, entry.Name), true);
        }
    }
}

// ---- Adversarial cases ----
public class Adv5ZipSlipController : Controller
{
  private readonly HttpClient _client; private readonly HttpClient http; private readonly IHttpClientFactory _factory;
  private readonly SqlConnection _conn; private readonly AppDb _db; private readonly IConfiguration _cfg;
  private static readonly string[] Allowed = { "name", "date" };
  private static readonly HashSet<string> Blocked = new() { "x" };
  public void Adv5Zs1(ZipArchive archive, string rootPath) {
    foreach (ZipArchiveEntry entry in archive.Entries) {
      string file = Path.Combine(rootPath, entry.FullName);
      string destPath = Path.GetFullPath(file);
      if (!destPath.StartsWith(rootPath, StringComparison.OrdinalIgnoreCase)) { throw new NotSupportedException(); }
      // ok: csharp-zip-slip
      entry.ExtractToFile(file, true); } }
  public void Adv5Zs2(ZipArchive archive, string rootPath) {
    foreach (ZipArchiveEntry entry in archive.Entries) {
      string file = Path.Combine(rootPath, entry.FullName);
      string destPath = Path.GetFullPath(file);
      // ruleid: csharp-zip-slip
      entry.ExtractToFile(file, true); } }
  public void Adv5Zs3(ZipArchive archive, string rootPath) {
    foreach (ZipArchiveEntry entry in archive.Entries) {
      var file = Path.Combine(rootPath, entry.FullName);
      var full = Path.GetFullPath(file);
      if (!full.StartsWith(rootPath + Path.DirectorySeparatorChar)) { continue; }
      // ok: csharp-zip-slip
      entry.ExtractToFile(file, true); } }
}

// --- Flows that cross a method or a class (cross-file analysis) ---
public class CrossMethodExtractor
{
    // The entry name is handed to another method, and to another class.
    public void ExtractAll(string zipPath, string target)
    {
        using var archive = ZipFile.OpenRead(zipPath);
        foreach (var entry in archive.Entries)
        {
            WriteEntry(entry, target, entry.FullName);
            EntryWriter.Write(entry, target, entry.FullName);
            WriteFlat(entry, target, entry.FullName);
        }
    }

    private void WriteEntry(ZipArchiveEntry entry, string target, string name)
    {
        var dest = Path.Combine(target, name);
        // ruleid: csharp-zip-slip
        entry.ExtractToFile(dest, true);
    }

    // The called method keeps the file name only.
    private void WriteFlat(ZipArchiveEntry entry, string target, string name)
    {
        var dest = Path.Combine(target, Path.GetFileName(name));
        // ok: csharp-zip-slip
        entry.ExtractToFile(dest, true);
    }
}

public static class EntryWriter
{
    public static void Write(ZipArchiveEntry entry, string target, string name)
    {
        var dest = Path.Combine(target, name);
        // ruleid: csharp-zip-slip
        entry.ExtractToFile(dest, true);
    }
}

// --- The full path compared in place with the target directory ---
public class InPlaceCheckedExtractor
{
    public void Extract(ZipArchive archive, string destination)
    {
        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            var target = Path.Combine(destination, entry.FullName);
            if (!Path.GetFullPath(target).StartsWith(Path.GetFullPath(destination) + Path.DirectorySeparatorChar))
            {
                throw new IOException("Entry is outside the target dir");
            }
            // ok: csharp-zip-slip
            entry.ExtractToFile(target, true);
        }
    }

    public void ExtractUnchecked(ZipArchive archive, string destination)
    {
        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            var target = Path.Combine(destination, entry.FullName);
            var full = Path.GetFullPath(target);
            // ruleid: csharp-zip-slip
            entry.ExtractToFile(target, true);
        }
    }
}

// --- The folder is taken from the entry path before that path is checked ---
public class FolderBeforeCheckExtractor
{
    public void Extract(ZipArchive archive, string destination)
    {
        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            var fullPath = Path.Combine(destination, entry.FullName);
            var directoryName = Path.GetDirectoryName(fullPath);
            if (!Path.GetFullPath(fullPath).StartsWith(Path.GetFullPath(destination) + Path.DirectorySeparatorChar))
            {
                throw new IOException("Entry is outside the target dir");
            }
            // ok: csharp-zip-slip
            Directory.CreateDirectory(directoryName);
            entry.ExtractToFile(fullPath, true);
        }
    }

    public void ExtractNoCheck(ZipArchive archive, string destination)
    {
        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            var fullPath = Path.Combine(destination, entry.FullName);
            var directoryName = Path.GetDirectoryName(fullPath);
            // ruleid: csharp-zip-slip
            Directory.CreateDirectory(directoryName);
        }
    }
}
