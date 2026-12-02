// Annotated test file for javascript-zip-slip. Deliberately vulnerable: do not run.
import fs from "fs";
import path from "path";
import AdmZip from "adm-zip";
import unzipper from "unzipper";
import yauzl from "yauzl";
import tar from "tar-stream";
import JSZip from "jszip";

export function admZip(file: string, target: string) {
  const zip = new AdmZip(file);
  for (const entry of zip.getEntries()) {
    const out = path.join(target, entry.entryName);
    // ruleid: javascript-zip-slip
    fs.writeFileSync(out, entry.getData());
  }
}

export function unzip(file: string, target: string) {
  fs.createReadStream(file)
    .pipe(unzipper.Parse())
    .on("entry", (entry) => {
      const dest = path.join(target, entry.path);
      // ruleid: javascript-zip-slip
      entry.pipe(fs.createWriteStream(dest));
    });
}

export function yauzlExtract(file: string, target: string) {
  yauzl.open(file, { lazyEntries: true }, (err, zipfile) => {
    zipfile.on("entry", function (entry) {
      if (/\/$/.test(entry.fileName)) {
        // ruleid: javascript-zip-slip
        fs.mkdirSync(target + "/" + entry.fileName, { recursive: true });
      }
    });
  });
}

export function tarStream(target: string) {
  const extract = tar.extract();
  extract.on("entry", (header, stream, next) => {
    // ruleid: javascript-zip-slip
    stream.pipe(fs.createWriteStream(path.resolve(target, header.name)));
    stream.on("end", next);
  });
}

export async function jszip(buf: Buffer, target: string) {
  const zip = await JSZip.loadAsync(buf);
  zip.forEach(async (relativePath, file) => {
    const content = await file.async("nodebuffer");
    // ruleid: javascript-zip-slip
    await fs.promises.writeFile(path.join(target, relativePath), content);
  });
}

export function checked(file: string, target: string) {
  const zip = new AdmZip(file);
  const root = path.resolve(target);
  for (const entry of zip.getEntries()) {
    const out = path.resolve(root, entry.entryName);
    if (!out.startsWith(root + path.sep)) {
      throw new Error("entry outside target");
    }
    // ok: javascript-zip-slip
    fs.writeFileSync(out, entry.getData());
  }
}

export function basenameOnly(file: string, target: string) {
  const zip = new AdmZip(file);
  for (const entry of zip.getEntries()) {
    // ok: javascript-zip-slip
    fs.writeFileSync(path.join(target, path.basename(entry.entryName)), entry.getData());
  }
}

export function builtin(file: string, target: string) {
  const zip = new AdmZip(file);
  // ok: javascript-zip-slip
  zip.extractAllTo(target, true);
}

export async function copyDir(src: string, target: string) {
  const dir = await fs.promises.opendir(src);
  for await (const file of dir) {
    // Directory entries of the local file system are not archive entries.
    // ok: javascript-zip-slip
    await fs.promises.copyFile(path.join(src, file.name), path.join(target, file.name));
  }
}

export function events(emitter: any, target: string) {
  emitter.on("entry", (item) => {
    // ok: javascript-zip-slip
    fs.writeFileSync(path.join(target, "log.txt"), String(item.size));
  });
}
