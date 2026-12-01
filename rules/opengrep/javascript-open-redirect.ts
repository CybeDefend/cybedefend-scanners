// Annotated test file for javascript-open-redirect. Deliberately vulnerable: do not run.
import express from "express";
import Koa from "koa";
import { Controller, Get, Query, Res } from "@nestjs/common";

const app = express();
const FRONTEND_URL = process.env.FRONTEND_URL;

app.get("/login", (req, res) => {
  // ruleid: javascript-open-redirect
  res.redirect(req.query.next);
});

app.get("/go", (req, res) => {
  const target = req.query.url as string;
  // ruleid: javascript-open-redirect
  res.redirect(302, target);
});

app.get("/back", (req, res) => {
  // ruleid: javascript-open-redirect
  res.redirect(req.get("Referer"));
});

app.get("/loc", (req, res) => {
  // ruleid: javascript-open-redirect
  res.setHeader("Location", "https://" + req.query.host + "/home");
  res.statusCode = 302;
  res.end();
});

app.get("/raw", (req, res) => {
  // ruleid: javascript-open-redirect
  res.writeHead(301, { Location: req.query.to });
  res.end();
});

app.get("/proto-relative", (req, res) => {
  // ruleid: javascript-open-redirect
  res.redirect("/" + req.query.path);
});

const koa = new Koa();
koa.use(async (ctx) => {
  // ruleid: javascript-open-redirect
  ctx.redirect(ctx.query.returnTo);
});

@Controller("auth")
export class AuthController {
  @Get("callback")
  callback(@Query("redirect_uri") redirectUri: string, @Res() res) {
    // ruleid: javascript-open-redirect
    return res.redirect(redirectUri);
  }

  @Get("profile")
  profile(@Query("id") id: string, @Res() res) {
    // ok: javascript-open-redirect
    return res.redirect(`/profile/${id}`);
  }
}

app.get("/user", (req, res) => {
  // ok: javascript-open-redirect
  res.redirect("/users/" + req.query.id);
});

app.get("/frontend", (req, res) => {
  // ok: javascript-open-redirect
  res.redirect(`${FRONTEND_URL}/reset?token=${req.query.token}`);
});

app.get("/absolute", (req, res) => {
  // ok: javascript-open-redirect
  res.redirect("https://app.example.com/orders/" + req.params.id);
});

app.get("/local-only", (req, res) => {
  const next = req.query.next;
  if (!next.startsWith("/") || next.startsWith("//")) return res.redirect("/");
  // ok: javascript-open-redirect
  res.redirect(next);
});

app.get("/allowlisted", (req, res) => {
  const ALLOWED = new Set(["/home", "/settings"]);
  const next = req.query.next;
  if (!ALLOWED.has(next)) return res.sendStatus(400);
  // ok: javascript-open-redirect
  res.redirect(next);
});

app.get("/checked", (req, res) => {
  const next = req.query.next;
  if (!isSafeRedirect(next)) return res.sendStatus(400);
  // ok: javascript-open-redirect
  res.redirect(next);
});

app.get("/encoded", (req, res) => {
  // ok: javascript-open-redirect
  res.redirect("/search?q=" + encodeURIComponent(req.query.q));
});

app.get("/constant", (req, res) => {
  // ok: javascript-open-redirect
  res.redirect(process.env.HOME_URL);
});

app.get("/header", (req, res) => {
  // ok: javascript-open-redirect
  res.setHeader("X-Request-Id", req.get("X-Request-Id"));
  res.end();
});

app.get("/share/:id", async (req, res) => {
  const share = await Shares.findById(req.params.id);
  // ok: javascript-open-redirect
  res.redirect(share.canonicalUrl);
});

app.get("/strip", (req, res) => {
  const url = req.originalUrl.replace("/size/w100", "");
  // ok: javascript-open-redirect
  res.redirect(url);
});

app.get("/groups/:slug", (req, res) => {
  // ok: javascript-open-redirect
  res.redirect(`${nconf.get("relative_path")}/groups/${req.params.slug}`);
});

app.post("/oauth/callback", (req, res) => {
  // ok: javascript-open-redirect
  res.redirect(303, `./callback?${new URLSearchParams(req.body)}`);
});

app.post("/oauth/callback2", (req, res) => {
  // ok: javascript-open-redirect
  res.redirect("../login?error=" + req.body.error);
});

app.get("/double-slash", (req, res) => {
  // ruleid: javascript-open-redirect
  res.redirect(`//${req.query.host}/home`);
});

app.get("/value-first", (req, res) => {
  // ruleid: javascript-open-redirect
  res.redirect(`${req.query.base}/home`);
});
