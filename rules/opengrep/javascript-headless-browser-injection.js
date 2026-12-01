// Annotated test file for javascript-headless-browser-injection. Deliberately vulnerable: do not run.
const puppeteer = require("puppeteer");
const wkhtmltopdf = require("wkhtmltopdf");
const escapeHtml = require("escape-html");
const express = require("express");
const app = express();

app.get("/screenshot", async (req, res) => {
  const browser = await puppeteer.launch();
  const page = await browser.newPage();
  // ruleid: javascript-headless-browser-injection
  await page.goto(req.query.url);
  res.send(await page.screenshot());
});

app.post("/pdf", async (req, res) => {
  const browser = await puppeteer.launch();
  const page = await browser.newPage();
  const html = `<h1>Invoice</h1><p>${req.body.note}</p>`;
  // ruleid: javascript-headless-browser-injection
  await page.setContent(html);
  res.send(await page.pdf());
});

app.post("/eval", async (req, res) => {
  const page = await getPage();
  // ruleid: javascript-headless-browser-injection
  const out = await page.evaluate("document.title + " + req.body.expr);
  res.json(out);
});

app.post("/wk", (req, res) => {
  // ruleid: javascript-headless-browser-injection
  wkhtmltopdf(req.body.html).pipe(res);
});

app.post("/pdf-safe", async (req, res) => {
  const page = await getPage();
  // ok: javascript-headless-browser-injection
  await page.setContent(`<h1>Invoice</h1><p>${escapeHtml(req.body.note)}</p>`);
  res.send(await page.pdf());
});

app.get("/report/:id", async (req, res) => {
  const page = await getPage();
  // ok: javascript-headless-browser-injection
  await page.goto("https://app.example.com/reports/" + req.params.id);
  res.send(await page.pdf());
});

app.get("/title", async (req, res) => {
  const page = await getPage();
  // ok: javascript-headless-browser-injection
  const title = await page.evaluate((sel) => document.querySelector(sel).textContent, req.query.sel);
  res.json(title);
});

app.get("/history", (req, res) => {
  // ok: javascript-headless-browser-injection
  router.goto(req.query.step);
  res.end();
});

async function render(url) {
  const page = await getPage();
  // ok: javascript-headless-browser-injection
  await page.goto(url);
}
