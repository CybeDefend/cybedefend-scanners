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
