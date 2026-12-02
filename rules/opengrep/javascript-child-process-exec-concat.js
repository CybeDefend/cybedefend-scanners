// Annotated test file for javascript-child-process-exec-concat. Deliberately vulnerable: do not run.
const cp = require("child_process");
const { exec, execFile, spawn } = require("child_process");
const util = require("util");
const shell = require("shelljs");
const express = require("express");
const app = express();
const execAsync = util.promisify(exec);

app.get("/ping", (req, res) => {
  const host = req.query.host;
  // ruleid: javascript-child-process-exec-concat
  cp.exec("ping -c 1 " + host, () => res.end());
});

app.post("/archive", (req, res) => {
  const { name } = req.body;
  // ruleid: javascript-child-process-exec-concat
  const out = cp.execSync(`tar czf ${name}.tgz ${name}`);
  res.send(out);
});

app.get("/list/:dir", (req, res) => {
  // ruleid: javascript-child-process-exec-concat
  exec("ls -l " + req.params.dir, () => {});
  res.end();
});

app.get("/convert", async (req, res) => {
  const cmd = ["convert", req.query.file, "out.png"].join(" ");
  // ruleid: javascript-child-process-exec-concat
  await execAsync(cmd);
  res.end();
});

app.get("/grep", (req, res) => {
  // ruleid: javascript-child-process-exec-concat
  spawn("grep " + req.query.pattern + " /var/log/app.log", { shell: true });
  res.end();
});

app.get("/sh", (req, res) => {
  // ruleid: javascript-child-process-exec-concat
  spawn("/bin/sh", ["-c", `git log ${req.query.ref}`]);
  res.end();
});

app.get("/shelljs", (req, res) => {
  // ruleid: javascript-child-process-exec-concat
  shell.exec("git checkout " + req.header("X-Branch"));
  res.end();
});

app.get("/ping-safe", (req, res) => {
  // ok: javascript-child-process-exec-concat
  execFile("ping", ["-c", "1", req.query.host], () => res.end());
});

app.get("/spawn-safe", (req, res) => {
  // ok: javascript-child-process-exec-concat
  spawn("git", ["log", "--", req.query.ref]);
  res.end();
});

app.get("/port", (req, res) => {
  const port = parseInt(req.query.port, 10);
  // ok: javascript-child-process-exec-concat
  cp.exec("lsof -i :" + port, () => res.end());
});

app.get("/checked", (req, res) => {
  const branch = req.query.branch;
  if (!/^[A-Za-z0-9._-]+$/.test(branch)) return res.sendStatus(400);
  // ok: javascript-child-process-exec-concat
  cp.exec("git checkout " + branch, () => res.end());
});

app.get("/regex", (req, res) => {
  // ok: javascript-child-process-exec-concat
  const m = /^(\d+)$/.exec(req.query.id);
  res.json(m);
});

function constant() {
  // ok: javascript-child-process-exec-concat
  cp.exec("ls -l /tmp", () => {});
}

function fromConfig(config) {
  // ok: javascript-child-process-exec-concat
  cp.exec("pg_dump " + config.database, () => {});
}

function ping(host) {
  // todoruleid: javascript-child-process-exec-concat
  cp.exec("ping -c 1 " + host, () => {}); // host comes from a caller: cross-function flow is not followed
}

// Next.js Server Action
async function convert(formData) {
  "use server";
  const name = formData.get("name");
  // An untyped Server Action parameter is not known to be a FormData from the client.
  // todoruleid: javascript-child-process-exec-concat
  exec(`convert uploads/${name} out.png`);
}

// AWS Lambda
exports.ping = async (event) => {
  const host = event.queryStringParameters.host;
  // ruleid: javascript-child-process-exec-concat
  return cp.execSync("ping -c 1 " + host).toString();
};

exports.pingSafe = async (event) => {
  const host = event.queryStringParameters.host;
  // ok: javascript-child-process-exec-concat
  return cp.execFileSync("ping", ["-c", "1", host]).toString();
};

// SvelteKit form action
const actions = {
  default: async ({ request }) => {
    const data = await request.formData();
    // ruleid: javascript-child-process-exec-concat
    exec("git clone " + data.get("repo"));
  },
};
