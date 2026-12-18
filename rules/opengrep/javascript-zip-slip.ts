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

// ---- Adversarial cases (evasions and their safe twins)
import fs from "node:fs/promises";
import * as fs2 from "fs";

// ---- zip slip
app.post("/z1", (req, res) => {
  fs.createReadStream(req.file.path).pipe(unzipper.Parse()).on("entry", (entry) => {
    // ruleid: javascript-zip-slip
    entry.pipe(fs.createWriteStream(path.join(DEST, entry.path)));
  });
});
app.post("/z2", (req, res) => {
  const zip = new AdmZip(req.file.path);
  for (const e of zip.getEntries()) {
    // ruleid: javascript-zip-slip
    fs.writeFileSync(path.join(DEST, e.entryName), e.getData());
  }
});
app.post("/z3", (req, res) => {
  const zip = new AdmZip(req.file.path);
  for (const e of zip.getEntries()) {
    const target = path.resolve(DEST, e.entryName);
    if (!target.startsWith(path.resolve(DEST) + path.sep)) continue;
    // ok: javascript-zip-slip
    fs.writeFileSync(target, e.getData());
  }
});
app.post("/z4", (req, res) => {
  const zip = new AdmZip(req.file.path);
  for (const e of zip.getEntries()) {
    // ok: javascript-zip-slip
    fs.writeFileSync(path.join(DEST, path.basename(e.entryName)), e.getData());
  }
});
app.post("/z6", async (req, res) => {
  yauzl.open(req.file.path, { lazyEntries: true }, (err, zipfile) => {
    zipfile.on("entry", (entry) => {
      zipfile.openReadStream(entry, (e, rs) => {
        // ruleid: javascript-zip-slip
        rs.pipe(fs.createWriteStream(path.join(DEST, entry.fileName)));
      });
    });
  });
});
app.post("/z", (req, res) => {
  fs2.createReadStream(req.file.path).pipe(unzipper.Parse()).on("entry", (entry) => {
    const name = entry.path;
    log(name);
    // ruleid: javascript-zip-slip
    entry.pipe(fs2.createWriteStream(path.join(DEST, name)));
  });
});

// ---- Inter-procedural flows (Opengrep 2.1.0, --enable-interfile)

function xfSink(v, target, entry) {
  // ruleid: javascript-zip-slip
  fs.writeFileSync(path.join(target, v), entry.getData());
}

export function xfUnzipA(file: string, target: string) {
  const zip = new AdmZip(file);
  for (const entry of zip.getEntries()) {
  xfSink(entry.entryName, target, entry);
  }
}

function xfIdent(v) {
  return v;
}
function xfConst(v) {
  return "fixed";
}

export function xfUnzipB(file: string, target: string) {
  const zip = new AdmZip(file);
  for (const entry of zip.getEntries()) {
  // ruleid: javascript-zip-slip
  fs.writeFileSync(path.join(target, xfIdent(entry.entryName)), entry.getData());
  }
}

export function xfUnzipC(file: string, target: string) {
  const zip = new AdmZip(file);
  for (const entry of zip.getEntries()) {
  // ok: javascript-zip-slip
  fs.writeFileSync(path.join(target, xfConst(entry.entryName)), entry.getData());
  }
}

function xfClean(v, target, entry) {
  const safe = path.basename(v);
  // ok: javascript-zip-slip
  fs.writeFileSync(path.join(target, safe), entry.getData());
}

export function xfUnzipD(file: string, target: string) {
  const zip = new AdmZip(file);
  for (const entry of zip.getEntries()) {
  xfClean(entry.entryName, target, entry);
  }
}

class XfRunner {
  run(v, target, entry) {
    // ruleid: javascript-zip-slip
    fs.writeFileSync(path.join(target, v), entry.getData());
  }
}
const xfRunner = new XfRunner();

export function xfUnzipE(file: string, target: string) {
  const zip = new AdmZip(file);
  for (const entry of zip.getEntries()) {
  xfRunner.run(entry.entryName, target, entry);
  }
}

function xfInner(v, target, entry) {
  // ruleid: javascript-zip-slip
  fs.writeFileSync(path.join(target, v), entry.getData());
}
function xfOuter(v, target, entry) {
  return xfInner(v, target, entry);
}

export function xfUnzipF(file: string, target: string) {
  const zip = new AdmZip(file);
  for (const entry of zip.getEntries()) {
  xfOuter(entry.entryName, target, entry);
  }
}

async function xfLoad(v) {
  return v;
}

export function xfUnzipP(file: string, target: string) {
  const zip = new AdmZip(file);
  for (const entry of zip.getEntries()) {
  xfLoad(entry.entryName).then((pv) => {
    // ruleid: javascript-zip-slip
    fs.writeFileSync(path.join(target, pv), entry.getData());
  });
  }
}

export function xfUnzipQ(file: string, target: string) {
  const zip = new AdmZip(file);
  for (const entry of zip.getEntries()) {
  Promise.resolve("fixed").then((pv) => {
    // ok: javascript-zip-slip
    fs.writeFileSync(path.join(target, pv), entry.getData());
  });
  }
}

// Pass 4: the parent segment refused with its separator before the write.
export function p4Extract(target: string) {
  const extract = tar.extract();
  extract.on("entry", (header, stream, next) => {
    const name = header.name.replace(/\\/g, "/");
    if (name.includes("../")) {
      stream.on("end", next);
      stream.resume();
      return;
    }
    // ok: javascript-zip-slip
    fs.mkdirSync(path.join(target, name));
    next();
  });
}

export function p4ExtractUnchecked(target: string) {
  const extract = tar.extract();
  extract.on("entry", (header, stream, next) => {
    const name = header.name.replace(/\\/g, "/");
    // ruleid: javascript-zip-slip
    fs.mkdirSync(path.join(target, name));
    next();
  });
}
