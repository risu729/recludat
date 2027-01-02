// The public surface: the tools at /mcp and the owner page at /enroll. Each has its
// own Access application. The Durable Object verifies the same sign-in once more.
import { Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
import { authorize } from "./access.mjs";
import { log } from "./log.mjs";
import { respondToTools } from "./mcp/server.mjs";
import { check } from "./wire.mjs";

const base = "/enroll";
const api = base + "/api";
const assets = {
  [base]: ["index.html", "text/html; charset=utf-8"],
  [base + "/"]: ["index.html", "text/html; charset=utf-8"],
  [base + "/index.mjs"]: ["index.mjs", "text/javascript; charset=utf-8"],
  [base + "/style.css"]: ["style.css", "text/css; charset=utf-8"],
  [base + "/provider-worker.mjs"]: ["provider-worker.mjs", "text/javascript; charset=utf-8"],
  [base + "/provider.wasm"]: ["provider.wasm", "application/wasm"],
};
const everywhere = {
  "Cache-Control": "private, no-store",
  "Referrer-Policy": "no-referrer",
  "X-Content-Type-Options": "nosniff",
};
const page = {
  "Content-Security-Policy": [
    "default-src 'none'",
    "base-uri 'none'",
    "frame-ancestors 'none'",
    "form-action 'none'",
    "script-src 'self' 'wasm-unsafe-eval'",
    "style-src 'self'",
    "connect-src 'self'",
    "worker-src 'self'",
  ].join("; "),
  "Cross-Origin-Opener-Policy": "same-origin",
  "Cross-Origin-Resource-Policy": "same-origin",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
  "X-Frame-Options": "DENY",
};
// A step of the sign-in has the limit of a provider request, and some room.
const maxMessage = 32 * 1024;
const jwtHeader = "cf-access-jwt-assertion";

const status = (code) => (c) => c.body(null, code);
// Also on an answer of a later handler or of the error handler.
const secured = (headers) => async (c, next) => {
  await next();
  for (const [name, value] of Object.entries(headers)) c.res.headers.set(name, value);
};
// Only the protected host, and no query, because Access and the logs see addresses.
const pinned = async (c, next) => {
  const { origin, search } = new URL(c.req.url);
  const host = c.env.MCP_HOST;
  if (!host || origin !== "https://" + host || search) return c.body(null, 404);
  return await next();
};
const signedIn = (application, resolveKeys) => async (c, next) => {
  const jwt = c.req.header(jwtHeader);
  const code = await authorize(jwt, c.env, application, resolveKeys);
  if (code !== 200) return c.body(null, code);
  c.set("jwt", jwt);
  return await next();
};
const only = (method) => async (c, next) => {
  if (c.req.method === method) return await next();
  return c.body(null, 405, { Allow: method });
};
// A page of another origin can neither send these headers nor read an answer.
const sameOrigin = async (c, next) => {
  const allowed =
    c.req.header("origin") === new URL(c.req.url).origin &&
    c.req.header("sec-fetch-site") === "same-origin" &&
    c.req.header("x-recludat-owner") === "v1" &&
    c.req.header("content-type") === "application/json" &&
    c.req.header("content-encoding") === undefined;
  return allowed ? await next() : c.body(null, 403);
};
// A browser names the origin. Other clients do not have one.
const noOtherOrigin = async (c, next) => {
  const origin = c.req.header("origin");
  if (origin !== undefined && origin !== new URL(c.req.url).origin) return c.body(null, 403);
  return await next();
};

/** `vaultOf` gives the Durable Object. Tests replace it and the keys of Access. */
export function createApp(vaultOf, resolveKeys) {
  // The exact path. Hono's own reading would decode it first.
  const app = new Hono({ getPath: (request) => new URL(request.url).pathname });
  app.notFound(status(404));
  app.onError((error, c) => {
    const owner = c.req.path.startsWith(base);
    log(owner ? "owner page failed" : "request failed", { error });
    return c.body(null, owner ? 409 : 500);
  });
  app.use(secured(everywhere));
  app.use(base + "/*", secured(page));
  app.use(pinned);

  app.all("/mcp", noOtherOrigin, signedIn("tools", resolveKeys), only("POST"), (c) =>
    respondToTools(c.req.raw, vaultOf(c), c.get("jwt")),
  );

  const owner = signedIn("enrollment", resolveKeys);
  const limited = bodyLimit({ maxSize: maxMessage, onError: status(413) });
  app.all(api, owner, only("POST"), sameOrigin, limited, async (c) =>
    c.json(await vaultOf(c).owner(c.get("jwt"), await c.req.json())),
  );
  for (const [path, [name, type]] of Object.entries(assets))
    app.all(path, owner, only("GET"), async (c) => {
      const address = new URL(base + "/" + name, c.req.url);
      const asset = await c.env.ASSETS.fetch(new Request(address));
      check(asset.status === 200, "status " + asset.status);
      return c.body(asset.body, 200, { "Content-Type": type });
    });
  return app;
}
