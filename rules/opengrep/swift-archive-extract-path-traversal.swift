// Annotated test file for swift-archive-extract-path-traversal. Deliberately vulnerable: do not run.
import Foundation
import ZIPFoundation

struct BundleInstaller {
    let fileManager = FileManager.default

    func unpack(zipURL: URL, destination: URL) throws {
        let archive = try Archive(url: zipURL, accessMode: .read)
        for entry in archive {
            // ruleid: swift-archive-extract-path-traversal
            _ = try archive.extract(entry, to: destination.appendingPathComponent(entry.path))
        }
    }

    func unpackFiles(zipURL: URL, destination: URL) throws {
        let archive = try Archive(url: zipURL, accessMode: .read)
        for entry in archive where entry.type == .file {
            let target = destination.appendingPathComponent(entry.path)
            // ruleid: swift-archive-extract-path-traversal
            _ = try archive.extract(entry, to: target)
        }
    }

    func unpackInMemory(zipURL: URL, destination: URL) throws {
        let archive = try Archive(url: zipURL, accessMode: .read)
        for entry in archive {
            var buffer = Data()
            _ = try archive.extract(entry) { chunk in buffer.append(chunk) }
            let target = URL(fileURLWithPath: entry.path, relativeTo: destination)
            // ruleid: swift-archive-extract-path-traversal
            try buffer.write(to: target)
        }
    }

    func unpackByPath(zipURL: URL, folder: String) throws {
        let archive = try Archive(url: zipURL, accessMode: .read)
        for item in archive {
            var buffer = Data()
            _ = try archive.extract(item) { chunk in buffer.append(chunk) }
            let target = "\(folder)/\(item.path)"
            // ruleid: swift-archive-extract-path-traversal
            fileManager.createFile(atPath: target, contents: buffer)
        }
    }

    func unpackDirectories(zipURL: URL, destination: URL) throws {
        let archive = try Archive(url: zipURL, accessMode: .read)
        archive.forEach { entry in
            let target = destination.appendingPathComponent(entry.path)
            // ruleid: swift-archive-extract-path-traversal
            try? fileManager.createDirectory(at: target, withIntermediateDirectories: true)
        }
    }

    func unpackStaged(zipURL: URL, staging: URL, destination: URL) throws {
        let archive = try Archive(url: zipURL, accessMode: .read)
        for entry in archive {
            let staged = staging.appendingPathComponent(UUID().uuidString)
            // ok: swift-archive-extract-path-traversal
            _ = try archive.extract(entry, to: staged)
            // ruleid: swift-archive-extract-path-traversal
            try fileManager.moveItem(at: staged, to: destination.appendingPathComponent(entry.path))
        }
    }

    // --- safe twins ---

    func wholeArchive(zipURL: URL, destination: URL) throws {
        // ok: swift-archive-extract-path-traversal
        try fileManager.unzipItem(at: zipURL, to: destination)
    }

    func contained(zipURL: URL, destination: URL) throws {
        let archive = try Archive(url: zipURL, accessMode: .read)
        let root = destination.standardizedFileURL.path + "/"
        for entry in archive {
            let target = destination.appendingPathComponent(entry.path)
            guard target.standardizedFileURL.path.hasPrefix(root) else { continue }
            // ok: swift-archive-extract-path-traversal
            _ = try archive.extract(entry, to: target)
        }
    }

    func noDotDot(zipURL: URL, destination: URL) throws {
        let archive = try Archive(url: zipURL, accessMode: .read)
        for entry in archive {
            let name = entry.path
            guard !name.contains(".."), !name.hasPrefix("/") else { continue }
            // ok: swift-archive-extract-path-traversal
            _ = try archive.extract(entry, to: destination.appendingPathComponent(name))
        }
    }

    func flattened(zipURL: URL, destination: URL) throws {
        let archive = try Archive(url: zipURL, accessMode: .read)
        for entry in archive {
            let name = URL(fileURLWithPath: entry.path).lastPathComponent
            // ok: swift-archive-extract-path-traversal
            _ = try archive.extract(entry, to: destination.appendingPathComponent(name))
        }
    }

    func fixedName(zipURL: URL, destination: URL) throws {
        let archive = try Archive(url: zipURL, accessMode: .read)
        guard let entry = archive["manifest.json"] else { return }
        // ok: swift-archive-extract-path-traversal
        _ = try archive.extract(entry, to: destination.appendingPathComponent("manifest.json"))
    }

    func helperChecked(zipURL: URL, destination: URL) throws {
        let archive = try Archive(url: zipURL, accessMode: .read)
        for entry in archive {
            let target = try containedURL(for: entry.path, in: destination)
            // ok: swift-archive-extract-path-traversal
            _ = try archive.extract(entry, to: target)
        }
    }

    func listOnly(zipURL: URL) throws -> [String] {
        let archive = try Archive(url: zipURL, accessMode: .read)
        var names = [String]()
        for entry in archive {
            // ok: swift-archive-extract-path-traversal
            names.append(entry.path)
        }
        return names
    }

    func byExtension(zipURL: URL, destination: URL) throws {
        let archive = try Archive(url: zipURL, accessMode: .read)
        for entry in archive {
            let ext = URL(fileURLWithPath: entry.path).pathExtension
            // ok: swift-archive-extract-path-traversal
            _ = try archive.extract(entry, to: destination.appendingPathComponent("data." + ext))
        }
    }

    func ownFiles(folder: URL, destination: URL) throws {
        let urls = try fileManager.contentsOfDirectory(at: folder, includingPropertiesForKeys: nil)
        for file in urls {
            // ok: swift-archive-extract-path-traversal
            try fileManager.copyItem(at: file, to: destination.appendingPathComponent(file.lastPathComponent))
        }
    }

    func readEntry(zipURL: URL) throws -> Data {
        let archive = try Archive(url: zipURL, accessMode: .read)
        var buffer = Data()
        for entry in archive where entry.path == "index.json" {
            // ok: swift-archive-extract-path-traversal
            _ = try archive.extract(entry) { chunk in buffer.append(chunk) }
        }
        return buffer
    }

    func sideEffectCheck(zipURL: URL, destination: URL) throws {
        let archive = try Archive(url: zipURL, accessMode: .read)
        for entry in archive {
            let target = destination.appendingPathComponent(entry.path)
            if !target.standardizedFileURL.path.hasPrefix(destination.standardizedFileURL.path) {
                throw CocoaError(.fileWriteInvalidFileName)
            }
            // ok: swift-archive-extract-path-traversal
            _ = try archive.extract(entry, to: target)
        }
    }

    func topLevelOnly(zipURL: URL) throws {
        let archive = try Archive(url: zipURL, accessMode: .read)
        for entry in archive {
            guard !entry.path.contains("/") else { continue }
            let target = fileManager.temporaryDirectory.appendingPathComponent(entry.path)
            // ok: swift-archive-extract-path-traversal
            _ = try archive.extract(entry, to: target)
        }
    }

    func startsWithRoot(zipURL: URL, destination: URL) throws {
        let archive = try Archive(url: zipURL, accessMode: .read)
        for entry in archive {
            let fullPath = destination.appendingPathComponent(entry.path).standardized.path
            guard fullPath.starts(with: destination.standardized.path) else {
                throw CocoaError(.fileWriteInvalidFileName)
            }
            // ok: swift-archive-extract-path-traversal
            fileManager.createFile(atPath: fullPath, contents: nil)
        }
    }

    func resolvedThenCompared(zipURL: URL, destination: URL) throws {
        let archive = try Archive(url: zipURL, accessMode: .read)
        let root = destination.standardizedFileURL.path
        for entry in archive {
            let target = destination.appendingPathComponent(entry.path)
            let resolved = target.standardizedFileURL.path
            guard resolved == root || resolved.hasPrefix(root + "/") else {
                throw CocoaError(.fileWriteInvalidFileName)
            }
            // ok: swift-archive-extract-path-traversal
            _ = try archive.extract(entry, to: target)
        }
    }

    private func containedURL(for path: String, in folder: URL) throws -> URL {
        let url = folder.appendingPathComponent(path).standardizedFileURL
        guard url.path.hasPrefix(folder.standardizedFileURL.path + "/") else {
            throw CocoaError(.fileWriteInvalidFileName)
        }
        return url
    }
}

// --- Flows that cross a function or a type (cross-file analysis) ---
final class FlowUnpacker {
    let fileManager = FileManager.default

    func unpackAll(zipURL: URL, destination: URL) throws {
        let archive = try Archive(url: zipURL, accessMode: .read)
        for entry in archive {
            // The entry path is handed to a method of the same type and to a
            // top-level function.
            try self.write(archive, entry, entry.path, destination)
            try flowExtract(archive, entry, entry.path, destination)
        }
    }

    func write(_ archive: Archive, _ entry: Entry, _ path: String, _ destination: URL) throws {
        // ruleid: swift-archive-extract-path-traversal
        _ = try archive.extract(entry, to: destination.appendingPathComponent(path))
    }
}

func flowExtract(_ archive: Archive, _ entry: Entry, _ path: String, _ destination: URL) throws {
    // ruleid: swift-archive-extract-path-traversal
    _ = try archive.extract(entry, to: destination.appendingPathComponent(path))
}

// --- A reader of the application's own, iterated as (entry, data) pairs ---
final class TarReader: Sequence {
    func extractContents(to directory: URL) throws {
        let fm = FileManager.default
        for (entry, data) in self {
            guard let p = entry.path else { continue }
            let target = directory.appending(path: p)
            // ruleid: swift-archive-extract-path-traversal
            try data.write(to: target, options: .atomic)
        }
    }

    func extractChecked(to directory: URL) throws {
        for (entry, data) in self {
            guard let p = entry.path else { continue }
            let target = directory.appending(path: p).standardizedFileURL
            guard target.path.hasPrefix(directory.standardizedFileURL.path + "/") else { continue }
            // ok: swift-archive-extract-path-traversal
            try data.write(to: target, options: .atomic)
        }
    }

    // Not an extraction: the entries of a listing, written under fixed names.
    func exportListing(to directory: URL) throws {
        var index = 0
        for (entry, data) in self {
            index += 1
            let target = directory.appending(path: "entry-\(index).bin")
            // ok: swift-archive-extract-path-traversal
            try data.write(to: target, options: .atomic)
        }
    }
}
