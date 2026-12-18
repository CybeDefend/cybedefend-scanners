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

// Next.js App Router route handlers and middleware
export async function GET(request: NextRequest) {
  const next = request.nextUrl.searchParams.get("next");
  // ruleid: javascript-open-redirect
  return NextResponse.redirect(new URL(next, request.url));
}

export async function middleware(request: NextRequest) {
  // ok: javascript-open-redirect
  return NextResponse.redirect(new URL("/login", request.url));
}

export async function middleware2(request: NextRequest) {
  const url = request.nextUrl.clone();
  url.pathname = "/login";
  // ok: javascript-open-redirect
  return NextResponse.redirect(url);
}

export async function middleware3(request: NextRequest) {
  const id = request.nextUrl.searchParams.get("id");
  // ok: javascript-open-redirect
  return NextResponse.redirect(new URL(`/items/${encodeURIComponent(id)}`, request.url));
}

export async function POST(request: Request) {
  const form = await request.formData();
  const returnTo = form.get("returnTo") as string;
  // ruleid: javascript-open-redirect
  return Response.redirect(returnTo, 303);
}

export async function PUT(request: Request) {
  const form = await request.formData();
  // A FormData getter called inline is not followed under assume-safe-functions.
  // todoruleid: javascript-open-redirect
  return Response.redirect(String(form.get("returnTo")), 303);
}

// Server Action
export async function signIn(formData: FormData) {
  "use server";
  const callbackUrl = formData.get("callbackUrl") as string;
  // ruleid: javascript-open-redirect
  redirect(callbackUrl);
}

export async function signIn2(formData: FormData) {
  "use server";
  // ok: javascript-open-redirect
  redirect("/dashboard");
}

// Remix / React Router loader
export async function loader({ request }: LoaderFunctionArgs) {
  const returnTo = new URL(request.url).searchParams.get("returnTo");
  // ruleid: javascript-open-redirect
  throw redirect(returnTo);
}

// SvelteKit server load
export async function load({ url }) {
  const redirectTo = url.searchParams.get("redirectTo");
  // ruleid: javascript-open-redirect
  throw redirect(303, redirectTo);
}

export async function load2({ url }) {
  // ok: javascript-open-redirect
  throw redirect(303, "/login");
}

// Hono
honoApp.get("/go", (c) => {
  // ruleid: javascript-open-redirect
  return c.redirect(c.req.query("to"));
});

// AWS Lambda proxy integration
export const handler = async (event) => {
  const target = event.queryStringParameters.target;
  // ruleid: javascript-open-redirect
  return { statusCode: 302, headers: { Location: target } };
};

export const handler2 = async (event) => {
  // ok: javascript-open-redirect
  return { statusCode: 302, headers: { Location: "/home" } };
};

// Fastify
fastifyApp.get("/out", async (request, reply) => {
  // ruleid: javascript-open-redirect
  return reply.redirect(request.query.url);
});

// ---- Adversarial cases (evasions and their safe twins)
import { redirect } from "next/navigation";
import { NextResponse } from "next/server";

app.get("/d1", (req, res) => {
  // ruleid: javascript-open-redirect
  res.redirect(req.query.next);
});
app.get("/d2", (req, res) => {
  const next = req.query.next || "/";
  // ruleid: javascript-open-redirect
  res.redirect(302, next);
});
app.get("/d3", (req, res) => {
  // ruleid: javascript-open-redirect
  res.redirect(`${req.query.returnTo}`);
});
app.get("/d4", (req, res) => {
  // ruleid: javascript-open-redirect
  res.redirect("https://" + req.query.host + "/welcome");
});
app.get("/d5", (req, res) => {
  // ruleid: javascript-open-redirect
  res.writeHead(302, { Location: req.query.url }).end();
});
app.get("/d6", (req, res) => {
  // ruleid: javascript-open-redirect
  res.status(302).location(req.query.url).end();
});
app.get("/d7", (req, res) => {
  const { returnTo } = req.session;
  // ok: javascript-open-redirect
  res.redirect(returnTo || "/");
});
app.get("/d8", (req, res) => {
  // a startsWith("/") check alone lets "//evil.example" through, kept as known limit
  const next = req.query.next;
  // a decode call nested in the sink argument on a local variable is not followed (function results are assumed safe in this rule)
  // todoruleid: javascript-open-redirect
  res.redirect(decodeURIComponent(next));
});
router.get("/d9", async (ctx) => {
  // ruleid: javascript-open-redirect
  ctx.redirect(ctx.query.next);
});
fastify.get("/d10", (request, reply) => {
  // ruleid: javascript-open-redirect
  reply.redirect(request.query.next);
});
hono.get("/d11", (c) => {
  // ruleid: javascript-open-redirect
  return c.redirect(c.req.query("next"));
});
export async function GET(request) {
  const next = request.nextUrl.searchParams.get("next");
  // ruleid: javascript-open-redirect
  return NextResponse.redirect(next);
}
export async function POST(request) {
  const next = new URL(request.url).searchParams.get("next");
  // ruleid: javascript-open-redirect
  return NextResponse.redirect(new URL(next));
}
export default async function LoginPage({ searchParams }) {
  // ruleid: javascript-open-redirect
  redirect(searchParams.callbackUrl);
}
export async function loader({ request }) {
  const url = new URL(request.url);
  // ruleid: javascript-open-redirect
  return redirect(url.searchParams.get("redirectTo"));
}
// ---- safe twins
app.get("/e1", (req, res) => {
  // ok: javascript-open-redirect
  res.redirect("/users/" + req.params.id);
});
app.get("/e2", (req, res) => {
  // ok: javascript-open-redirect
  res.redirect(`/search?q=${encodeURIComponent(req.query.q)}`);
});
app.get("/e3", (req, res) => {
  const next = req.query.next;
  if (!ALLOWED_REDIRECTS.includes(next)) return res.redirect("/");
  // ok: javascript-open-redirect
  res.redirect(next);
});
app.get("/e4", (req, res) => {
  const target = new URL(req.query.next, BASE_URL);
  if (target.origin !== new URL(BASE_URL).origin) return res.redirect("/");
  // ok: javascript-open-redirect
  res.redirect(target.toString());
});
app.get("/e5", (req, res) => {
  // ok: javascript-open-redirect
  res.redirect(req.originalUrl.replace(/\/+$/, "") || "/");
});
app.get("/e6", (req, res) => {
  // ok: javascript-open-redirect
  res.redirect(`${config.appUrl}/reset?token=${req.query.token}`);
});
export async function PUT(request) {
  // ok: javascript-open-redirect
  return NextResponse.redirect(new URL("/login", request.url));
}
app.get("/e8", (req, res) => {
  const dest = ROUTES[req.query.page] ?? "/";
  // ok: javascript-open-redirect
  res.redirect(dest);
});
app.get("/e9", (req, res) => {
  // ok: javascript-open-redirect
  res.redirect("back");
});
app.get("/e10", (req, res) => {
  const next = req.query.next;
  if (typeof next === "string" && next.startsWith("/") && !next.startsWith("//")) {
    // ok: javascript-open-redirect
    return res.redirect(next);
  }
  res.redirect("/");
});
app.post("/acs", (req, res) => {
  const relayState = req.body?.RelayState;
  if (relayState && isLoginRedirectAllowed(relayState, providerName) === false) {
    throw new InvalidPayloadError({ reason: "bad redirect" });
  }
  if (relayState) {
    // ok: javascript-open-redirect
    return res.redirect(relayState);
  }
  res.redirect("/");
});
app.post("/acs2", (req, res) => {
  const relayState = req.body?.RelayState;
  if (relayState) {
    // ruleid: javascript-open-redirect
    return res.redirect(relayState);
  }
  res.redirect("/");
});
app.get("/cb", (req, res) => {
  const next = req.query.next;
  if (!next || !ALLOWED.includes(next)) return res.redirect("/");
  // ok: javascript-open-redirect
  res.redirect(next);
});

// values read straight out of a submitted form or the query string
export async function finishLogin(prev: unknown, formData: FormData) {
  // ruleid: javascript-open-redirect
  redirect(formData.get("next") as string);
}
export async function callback(request: Request) {
  // ruleid: javascript-open-redirect
  return Response.redirect(new URL(request.url).searchParams.get("returnTo"));
}
export async function callbackLocal(request: Request) {
  const next = new URL(request.url).searchParams.get("returnTo") ?? "/";
  if (!next.startsWith("/") || next.startsWith("//")) return Response.redirect(new URL("/", request.url));
  // ok: javascript-open-redirect
  return Response.redirect(new URL(next, request.url));
}

// ---- Inter-procedural flows (Opengrep 2.1.0, --enable-interfile)

function xfSink(v, res) {
  // ruleid: javascript-open-redirect
  res.redirect(v);
}

app.get("/xfA", (req, res) => {
  xfSink(req.query.v, res);
});

function xfIdent(v) {
  return v;
}
function xfConst(v) {
  return "fixed";
}

app.get("/xfB", (req, res) => {
  // ruleid: javascript-open-redirect
  res.redirect(xfIdent(req.query.v));
});

app.get("/xfC", (req, res) => {
  // ok: javascript-open-redirect
  res.redirect(xfConst(req.query.v));
});

function xfClean(v, res) {
  const safe = parseInt(v, 10);
  // ok: javascript-open-redirect
  res.redirect(safe);
}

app.get("/xfD", (req, res) => {
  xfClean(req.query.v, res);
});

class XfRunner {
  run(v, res) {
    // ruleid: javascript-open-redirect
    res.redirect(v);
  }
}
const xfRunner = new XfRunner();

app.get("/xfE", (req, res) => {
  xfRunner.run(req.query.v, res);
});

function xfInner(v, res) {
  // ruleid: javascript-open-redirect
  res.redirect(v);
}
function xfOuter(v, res) {
  return xfInner(v, res);
}

app.get("/xfF", (req, res) => {
  xfOuter(req.query.v, res);
});

function xfRead(req) {
  return req.query.v;
}

app.get("/xfG", (req, res) => {
  // ruleid: javascript-open-redirect
  res.redirect(xfRead(req));
});

async function xfLoad(v) {
  return v;
}

app.get("/xfP", (req, res) => {
  xfLoad(req.query.v).then((pv) => {
    // ruleid: javascript-open-redirect
    res.redirect(pv);
  });
});

app.get("/xfQ", (req, res) => {
  Promise.resolve("fixed").then((pv) => {
    // ok: javascript-open-redirect
    res.redirect(pv);
  });
});

// Pass 2: the request named by its place or its type, req.path, nested
// destructuring, the body read from the stream, callbacks over a collection.
app.get("/p2a", (r, res) => {
  // ruleid: javascript-open-redirect
  res.redirect(r.query.v);
});

app.post("/p2b", (_req, res) => {
  const { v } = _req.body;
  // ruleid: javascript-open-redirect
  res.redirect(v);
});

// (err, res) is the callback of an HTTP client, not a handler
upstream.get("/p2c", (err, res) => {
  // ok: javascript-open-redirect
  res.redirect(err.body);
});

function p2Worker(job, done, res) {
  // ok: javascript-open-redirect
  res.redirect(job.body);
}

app.post("/p2d", ({ body }, res) => {
  // ruleid: javascript-open-redirect
  res.redirect(body.v);
});

app.post("/p2e", (req, res) => {
  const { params: { v }, body: data } = req;
  // ruleid: javascript-open-redirect
  res.redirect(v);
});

app.get("/p2f", (req, res) => {
  // ruleid: javascript-open-redirect
  res.redirect(req.path);
});

http.createServer((request, res) => {
  request.on("data", (chunk) => {
    // ruleid: javascript-open-redirect
    res.redirect(chunk.toString());
  });
});

app.post("/p2g", (req, res) => {
  req.body.items.forEach((it) => {
    // ruleid: javascript-open-redirect
    res.redirect(it.v);
  });
});

app.post("/p2h", (req, res) => {
  ["a", "b"].forEach((it) => {
    // ok: javascript-open-redirect
    res.redirect(it);
  });
});

function p2Typed(httpReq: Request, out: Response, res: any) {
  // ruleid: javascript-open-redirect
  res.redirect(httpReq.query.v as string);
}

async function p2Fastify(incoming: FastifyRequest<{ Querystring: { v: string } }>, res: any) {
  // ruleid: javascript-open-redirect
  res.redirect(incoming.query.v);
}

// a job description is not an HTTP request
function p2Job(job: JobRequest, done: any, res: any) {
  // ok: javascript-open-redirect
  res.redirect(job.body);
}
