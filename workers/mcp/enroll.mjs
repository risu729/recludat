import { authorize } from "./access.mjs";
import { known, log, timed } from "../log.mjs";
import { accountLabel, check, exact, fingerprint } from "../wire.mjs";
import { generation, newTicket } from "../ticket.mjs";

const base = "/enroll";
const assets = new Map([
  [base, ["index.html", "text/html; charset=utf-8"]],
  [base + "/", ["index.html", "text/html; charset=utf-8"]],
  [base + "/index.mjs", ["index.mjs", "text/javascript; charset=utf-8"]],
  [base + "/style.css", ["style.css", "text/css; charset=utf-8"]],
  [base + "/provider-worker.mjs", ["provider-worker.mjs", "text/javascript; charset=utf-8"]],
  [base + "/provider.wasm", ["provider.wasm", "application/wasm"]],
]);
const policy = [
  "default-src 'none'",
  "base-uri 'none'",
  "frame-ancestors 'none'",
  "form-action 'none'",
  "script-src 'self' 'wasm-unsafe-eval'",
  "style-src 'self'",
  "connect-src 'self'",
  "worker-src 'self'",
].join("; ");
function respond(status, body = null, type = "application/json") {
  return new Response(body, {
    status,
    headers: {
      "Content-Type": type,
      "Cache-Control": "private, no-store",
      "Content-Security-Policy": policy,
      "Cross-Origin-Opener-Policy": "same-origin",
      "Cross-Origin-Resource-Policy": "same-origin",
      "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
      "Referrer-Policy": "no-referrer",
      "X-Content-Type-Options": "nosniff",
      "X-Frame-Options": "DENY",
    },
  });
}
async function json(request) {
  const limit = 400 * 1024;
  const declared = request.headers.get("content-length");
  check(!declared || Number(declared) <= limit);
  const reader = request.body.getReader();
  const decoder = new TextDecoder("utf8", { fatal: true });
  let length = 0;
  let value = "";
  try {
    for (;;) {
      const chunk = await reader.read();
      if (chunk.done) break;
      length += chunk.value.byteLength;
      check(length <= limit);
      value += decoder.decode(chunk.value, { stream: true });
    }
    return JSON.parse(value + decoder.decode());
  } finally {
    reader.releaseLock();
  }
}
function sealed(payload) {
  check(
    typeof payload === "string" &&
      payload.length <= 192 * 1024 &&
      /^[a-zA-Z0-9_-]+\.\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+$/u.test(payload),
  );
}
// The page needs one name for everything that only a revocation can clear.
const states = { empty: "empty", active: "active", pending: "incomplete", unusable: "incomplete" };
async function inspect(call) {
  const status = await call("status");
  exact(status, ["phase", "id"]);
  const { phase, id } = status;
  generation(id);
  check(Object.hasOwn(states, phase));
  return { id, state: states[phase], revision: await revisionOf(id) };
}
// Names one connection or attempt without giving its ID.
function revisionOf(id) {
  return fingerprint(JSON.stringify(["connection-v1", id]));
}
// Without this answer the owner can still see and revoke the connection.
async function connectedAccount(call) {
  try {
    const account = await call("account");
    accountLabel(account);
    return account;
  } catch (error) {
    log("account not shown", { error });
    return null;
  }
}
const operations = ["state", "saved", "clear-saved", "start", "revoke", "relay", "finish"];
async function operation(request, env) {
  const input = await json(request);
  return await timed("owner request", { operation: known(input?.op, operations) }, async () => {
    const token = await env.ENROLL_TOKEN.getToken();
    return await perform(input, (name, ...args) => env.OWNER.owner(token, name, ...args));
  });
}
async function perform(input, call) {
  const { op, id } = input;
  if (op === "state") {
    exact(input, ["op"]);
    const { state, revision } = await inspect(call);
    return { state, revision, account: state === "active" ? await connectedAccount(call) : null };
  }
  if (op === "saved") {
    exact(input, ["op"]);
    const saved = await call("saved");
    exact(saved, ["versions", "changes"]);
    for (const count of Object.values(saved)) check(Number.isSafeInteger(count) && count >= 0);
    return saved;
  }
  if (op === "clear-saved") {
    exact(input, ["op"]);
    check((await call("clearSaved")) === true);
    return { ok: true };
  }
  if (op === "start" || op === "revoke") {
    exact(input, op === "start" ? ["op", "revision", "server"] : ["op", "revision"]);
    const current = await inspect(call);
    check(current.revision === input.revision, "connection changed");
    if (op === "revoke") {
      check((await call("revoke", current.id)) === true);
      return { ok: true };
    }
    check(current.state === "empty");
    const ticket = newTicket(input.server);
    const key = await call("begin", current.id, ticket);
    exact(key, ["kty", "crv", "x", "y"]);
    check(key.kty === "EC" && key.crv === "P-256");
    // Lets the page clear this attempt, and no other one, if it fails.
    return { ticket, key, pending: await revisionOf(ticket.id) };
  }
  generation(id);
  if (op === "relay") {
    exact(input, ["op", "id", "index", "payload"]);
    check(Number.isInteger(input.index) && input.index >= 0 && input.index < 7);
    sealed(input.payload);
    const packet = await call("relay", id, input.index, input.payload);
    check(typeof packet === "string" && packet.length <= 22 * 1024 * 1024);
    return { packet };
  }
  exact(input, ["op", "id", "payload"]);
  check(op === "finish");
  sealed(input.payload);
  check((await call("finish", id, input.payload)) === true);
  return { ok: true, revision: await revisionOf(id) };
}

export async function owner(request, env, resolveKeys) {
  const url = new URL(request.url);
  if (
    !env.MCP_HOST ||
    url.origin !== "https://" + env.MCP_HOST ||
    url.search ||
    (!assets.has(url.pathname) && url.pathname !== base + "/api")
  )
    return respond(404);
  if (!env.ACCESS_AUDIENCE || env.ACCESS_AUDIENCE === env.ENROLL_AUDIENCE) return respond(503);
  const status = await authorize(
    request,
    {
      ACCESS_ISSUER: env.ACCESS_ISSUER,
      ACCESS_AUDIENCE: env.ENROLL_AUDIENCE,
      OWNER_SUBJECT: env.OWNER_SUBJECT,
    },
    resolveKeys,
  );
  if (status !== 200) return respond(status);
  try {
    if (url.pathname === base + "/api") {
      if (request.method !== "POST") return respond(405);
      if (
        request.headers.get("origin") !== url.origin ||
        request.headers.get("sec-fetch-site") !== "same-origin" ||
        request.headers.get("x-recludat-owner") !== "v1" ||
        request.headers.get("content-type") !== "application/json" ||
        request.headers.has("content-encoding")
      )
        return respond(403);
      return respond(200, JSON.stringify(await operation(request, env)));
    }
    if (request.method !== "GET") return respond(405);
    const [name, type] = assets.get(url.pathname);
    const asset = await env.ASSETS.fetch(new Request(new URL(base + "/" + name, url.origin)));
    check(asset.status === 200, "status " + asset.status);
    return respond(200, asset.body, type);
  } catch (error) {
    log("owner page failed", { error });
    return respond(409);
  }
}
