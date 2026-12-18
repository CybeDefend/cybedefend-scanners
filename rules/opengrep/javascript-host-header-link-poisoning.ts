// Annotated test file for javascript-host-header-link-poisoning. Deliberately vulnerable: do not run.
import express from "express";
import nodemailer from "nodemailer";
import sgMail from "@sendgrid/mail";
import { NextRequest, NextResponse } from "next/server";
import { Resend } from "resend";

const app = express();
const transporter = nodemailer.createTransport({});
const resend = new Resend(process.env.RESEND_KEY);

app.post("/forgot", async (req, res) => {
  const user = await User.findOne({ email: req.body.email });
  const token = crypto.randomBytes(32).toString("hex");
  const resetUrl = `${req.protocol}://${req.get("host")}/reset/${token}`;
  // ruleid: javascript-host-header-link-poisoning
  await transporter.sendMail({ to: user.email, subject: "Reset", html: `<a href="${resetUrl}">Reset</a>` });
  const verifyUrl = "https://" + req.headers.host + "/verify?token=" + token;
  // ruleid: javascript-host-header-link-poisoning
  await sendVerificationEmail(user.email, verifyUrl);
  const origin = req.headers["x-forwarded-host"];
  // ruleid: javascript-host-header-link-poisoning
  await sgMail.send({ to: user.email, from: "no-reply@example.com", text: `https://${origin}/invite/${token}` });
  // ruleid: javascript-host-header-link-poisoning
  await this.mailService.sendPasswordReset(user, `${req.headers.origin}/reset/${token}`);
  // ok: javascript-host-header-link-poisoning
  await transporter.sendMail({ to: user.email, html: `<a href="${process.env.APP_URL}/reset/${token}">Reset</a>` });
  // ok: javascript-host-header-link-poisoning
  await transporter.sendMail({ to: user.email, text: `Hello ${req.body.name}` });
  // ok: javascript-host-header-link-poisoning
  logger.info(`reset requested via ${req.get("host")}`);
  // ok: javascript-host-header-link-poisoning
  res.redirect(`${req.protocol}://${req.hostname}/done`);
});

export async function POST(request: NextRequest) {
  const { email } = await request.json();
  const token = await createMagicToken(email);
  const link = `${request.nextUrl.origin}/api/auth/callback?token=${token}`;
  // ruleid: javascript-host-header-link-poisoning
  await resend.emails.send({ to: email, subject: "Sign in", html: `<a href="${link}">Sign in</a>` });
  const base = new URL(request.url).origin;
  // ruleid: javascript-host-header-link-poisoning
  await sendMagicLinkEmail({ email, url: `${base}/login?token=${token}` });
  // ok: javascript-host-header-link-poisoning
  await sendMagicLinkEmail({ email, url: `${process.env.NEXT_PUBLIC_APP_URL}/login?token=${token}` });
  // ok: javascript-host-header-link-poisoning
  return NextResponse.json({ origin: request.nextUrl.origin });
}

router.post("/invite", async (ctx) => {
  const url = `${ctx.origin}/join/${ctx.request.body.code}`;
  // ruleid: javascript-host-header-link-poisoning
  await mailer.send({ to: ctx.request.body.email, html: url });
  // ok: javascript-host-header-link-poisoning
  await socket.send(url);
});

// ---- More shapes

app2.post("/forgot", async (req, res) => {
  const link = `https://${req.headers.host}/reset?token=${token}`;
  // ruleid: javascript-host-header-link-poisoning
  await mailer.sendMail({ to: user.email, html: `<a href="${link}">reset</a>` });
});
app2.post("/forgot2", async (req, res) => {
  const link = `${config.baseUrl}/reset?token=${token}`;
  // ok: javascript-host-header-link-poisoning
  await mailer.sendMail({ to: user.email, html: `<a href="${link}">reset</a>` });
});

// ---- Inter-procedural flows (Opengrep 2.1.0, --enable-interfile)

async function xfSink(v, res) {
  // ruleid: javascript-host-header-link-poisoning
  await transporter.sendMail({ to: "a@example.com", html: "https://" + v + "/reset" });
}

app.get("/xfA", async (req, res) => {
  await xfSink(req.headers.host, res);
});

function xfIdent(v) {
  return v;
}
function xfConst(v) {
  return "fixed";
}

app.get("/xfB", async (req, res) => {
  // ruleid: javascript-host-header-link-poisoning
  await transporter.sendMail({ to: "a@example.com", html: "https://" + xfIdent(req.headers.host) + "/reset" });
});

app.get("/xfC", async (req, res) => {
  // ok: javascript-host-header-link-poisoning
  await transporter.sendMail({ to: "a@example.com", html: "https://" + xfConst(req.headers.host) + "/reset" });
});

async function xfClean(v, res) {
  const safe = process.env.PUBLIC_HOST;
  // ok: javascript-host-header-link-poisoning
  await transporter.sendMail({ to: "a@example.com", html: "https://" + safe + "/reset" });
}

app.get("/xfD", async (req, res) => {
  await xfClean(req.headers.host, res);
});

class XfRunner {
  async run(v, res) {
    // ruleid: javascript-host-header-link-poisoning
    await transporter.sendMail({ to: "a@example.com", html: "https://" + v + "/reset" });
  }
}
const xfRunner = new XfRunner();

app.get("/xfE", async (req, res) => {
  await xfRunner.run(req.headers.host, res);
});

async function xfInner(v, res) {
  // ruleid: javascript-host-header-link-poisoning
  await transporter.sendMail({ to: "a@example.com", html: "https://" + v + "/reset" });
}
async function xfOuter(v, res) {
  return xfInner(v, res);
}

app.get("/xfF", async (req, res) => {
  await xfOuter(req.headers.host, res);
});

function xfRead(req) {
  return req.headers.host;
}

app.get("/xfG", async (req, res) => {
  // ruleid: javascript-host-header-link-poisoning
  await transporter.sendMail({ to: "a@example.com", html: "https://" + xfRead(req) + "/reset" });
});

async function xfLoad(v) {
  return v;
}

app.get("/xfP", async (req, res) => {
  xfLoad(req.headers.host).then(async (pv) => {
    // ruleid: javascript-host-header-link-poisoning
    await transporter.sendMail({ to: "a@example.com", html: "https://" + pv + "/reset" });
  });
});

app.get("/xfQ", async (req, res) => {
  Promise.resolve("fixed").then(async (pv) => {
    // ok: javascript-host-header-link-poisoning
    await transporter.sendMail({ to: "a@example.com", html: "https://" + pv + "/reset" });
  });
});
