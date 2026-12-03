// Annotated test file for javascript-ldap-injection. Deliberately vulnerable: do not run.
import express from "express";
import ldap from "ldapjs";
import { Client } from "ldapts";
import { filter as ldapFilter } from "ldap-escape";

const app = express();
const client = ldap.createClient({ url: "ldap://ldap.example.org" });
const ts = new Client({ url: "ldap://ldap.example.org" });

app.get("/user", (req, res) => {
  // ruleid: javascript-ldap-injection
  client.search("ou=people,dc=example,dc=org", { filter: "(uid=" + req.query.uid + ")", scope: "sub" }, (err, r) => res.end());
});

app.post("/login", async (req, res) => {
  const user = req.body.username;
  const f = `(&(objectClass=person)(mail=${user}))`;
  // ruleid: javascript-ldap-injection
  const { searchEntries } = await ts.search("dc=example,dc=org", { filter: f });
  // ruleid: javascript-ldap-injection
  await ts.bind("uid=" + user + ",ou=people,dc=example,dc=org", req.body.password);
  res.json(searchEntries);
});

app.get("/opts", (req, res) => {
  const opts = { filter: "(cn=" + req.params.cn + ")", attributes: ["mail"] };
  // ruleid: javascript-ldap-injection
  client.search("dc=example,dc=org", opts, (err, r) => res.end());
});

app.get("/parse", (req, res) => {
  // ruleid: javascript-ldap-injection
  const parsed = ldap.parseFilter("(sn=" + req.query.sn + ")");
  res.json(parsed);
});

app.get("/escaped", (req, res) => {
  // ok: javascript-ldap-injection
  client.search("dc=example,dc=org", { filter: ldapFilter`(uid=${req.query.uid})` }, (e, r) => res.end());
});

app.get("/escaped2", (req, res) => {
  const safe = escapeLdapFilter(req.query.uid);
  // ok: javascript-ldap-injection
  client.search("dc=example,dc=org", { filter: "(uid=" + safe + ")" }, (e, r) => res.end());
});

app.get("/object-filter", (req, res) => {
  const eq = new ldap.EqualityFilter({ attribute: "uid", value: req.query.uid });
  // ok: javascript-ldap-injection
  client.search("dc=example,dc=org", { filter: eq }, (e, r) => res.end());
});

app.get("/constant", (req, res) => {
  // ok: javascript-ldap-injection
  client.search("dc=example,dc=org", { filter: "(objectClass=person)", sizeLimit: Number(req.query.limit) }, (e, r) => res.end());
});

app.get("/allowlist", (req, res) => {
  const group = req.query.group;
  if (!["admins", "staff"].includes(group)) return res.sendStatus(400);
  // ok: javascript-ldap-injection
  client.search("dc=example,dc=org", { filter: "(cn=" + group + ")" }, (e, r) => res.end());
});

app.post("/bind-config", async (req, res) => {
  // ok: javascript-ldap-injection
  await ts.bind(process.env.LDAP_BIND_DN, process.env.LDAP_BIND_PW);
  res.end();
});

// ---- More shapes
import xpath from "xpath";
import jwt from "jsonwebtoken";

// ---- ldap / xpath / headless / csv / host header / jwt decode
app2.post("/ldap", (req, res) => {
  // ruleid: javascript-ldap-injection
  client.search("ou=users,dc=example,dc=com", { filter: `(uid=${req.body.user})`, scope: "sub" }, cb);
});
app2.post("/ldap2", (req, res) => {
  // ok: javascript-ldap-injection
  client.search("ou=users,dc=example,dc=com", { filter: new ldap.EqualityFilter({ attribute: "uid", value: req.body.user }), scope: "sub" }, cb);
});
