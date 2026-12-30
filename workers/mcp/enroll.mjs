import { authorize } from "./access.mjs";
import { known, log, timed } from "../log.mjs";
import { accountLabel, check, concealed, exact, fingerprint } from "../wire.mjs";
import { opened } from "../open.mjs";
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
function verifyStatus(status) {
  exact(status, ["phase", "id"]);
  generation(status.id);
  check(["active", "pending", "empty", "incomplete"].includes(status.phase));
}
function revisionOf(syncId, vaultId) {
  return fingerprint(JSON.stringify([syncId, vaultId]));
}
async function inspect(sync, vault) {
  const [s, v] = await Promise.all([sync.status(), vault.status()]);
  verifyStatus(s);
  verifyStatus(v);
  const state =
    s.phase === "empty" && v.phase === "empty"
      ? "empty"
      : s.phase === "active" && v.phase === "active" && v.id === s.id
        ? "active"
        : "incomplete";
  const revision = await revisionOf(s.id, v.id);
  return { syncId: s.id, vaultId: v.id, visible: { state, revision } };
}
// Without this answer the owner can still see and revoke the connection.
async function connectedAccount(sync) {
  try {
    const account = await sync.account();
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
  const run = () =>
    opened(env.OWNER_SYNC, env.ENROLL_SYNC_TOKEN, (sync) =>
      opened(env.OWNER_VAULT, env.ENROLL_VAULT_TOKEN, async (vault) => {
        // Change neither store unless both answer.
        await Promise.all([sync, vault]);
        return await perform(input, sync, vault);
      }),
    );
  return await timed("owner request", { operation: known(input?.op, operations) }, run);
}
async function perform(input, sync, vault) {
  const { op, id } = input;
  if (op === "state") {
    exact(input, ["op"]);
    const { visible } = await inspect(sync, vault);
    return {
      ...visible,
      account: visible.state === "active" ? await connectedAccount(sync) : null,
    };
  }
  if (op === "saved") {
    exact(input, ["op"]);
    const [versions, changes] = await Promise.all([sync.versionCount(), vault.receiptCount()]);
    for (const count of [versions, changes]) check(Number.isSafeInteger(count) && count >= 0);
    return { versions, changes };
  }
  if (op === "clear-saved") {
    exact(input, ["op"]);
    // Each store reports its own failure. The page then counts what is left.
    const cleared = await Promise.allSettled([sync.clearVersions(), vault.clearReceipts()]);
    check(cleared.every(({ value }) => value === true));
    return { ok: true };
  }
  if (op === "start" || op === "revoke") {
    exact(input, op === "start" ? ["op", "revision", "server"] : ["op", "revision"]);
    const { syncId, vaultId, visible } = await inspect(sync, vault);
    check(visible.revision === input.revision, "connection changed");
    if (op === "revoke") {
      const result = await Promise.allSettled([vault.revoke(vaultId), sync.revoke(syncId)]);
      check(result.every((item) => item.status === "fulfilled" && item.value === true));
      check((await inspect(sync, vault)).visible.state === "empty");
      return { ok: true };
    }
    check(visible.state === "empty");
    const ticket = newTicket(input.server);
    // Wait for both, so that nothing can begin after the cleanup below.
    const begun = await Promise.allSettled([
      sync.begin(syncId, ticket),
      vault.begin(vaultId, ticket),
    ]);
    const [syncKey, vaultKey] = begun.map(({ value }) => value);
    try {
      for (const key of [syncKey, vaultKey]) {
        exact(key, ["kty", "crv", "x", "y"]);
        check(key.kty === "EC" && key.crv === "P-256");
      }
      check(syncKey.x !== vaultKey.x);
    } catch (error) {
      // One half alone is of no use. Do not leave it pending.
      await Promise.allSettled([sync.revoke(ticket.id), vault.revoke(ticket.id)]);
      throw concealed(error);
    }
    // Lets the page clear this attempt, and no other one, if it fails.
    const pending = await revisionOf(ticket.id, ticket.id);
    return { ticket, syncKey, vaultKey, pending };
  }
  generation(id);
  if (op === "relay") {
    exact(input, ["op", "id", "index", "payload"]);
    check(Number.isInteger(input.index) && input.index >= 0 && input.index < 7);
    sealed(input.payload);
    const packet = await sync.relay(id, input.index, input.payload);
    check(typeof packet === "string" && packet.length <= 22 * 1024 * 1024);
    return { packet };
  }
  exact(input, ["op", "id", "sync", "vault"]);
  check(op === "finish");
  sealed(input.sync);
  sealed(input.vault);
  // Neither half is usable on its own. Vault activates only after reading
  // fresh ciphertext from Sync and verifying the owner's sealed digest.
  check((await sync.stage(id, input.sync)) === true);
  try {
    check((await vault.stage(id, input.vault)) === true, "connection not activated");
  } catch (error) {
    // Only the invocation that consumed this exact Sync grant can clean
    // up a partial activation. A replay cannot revoke a successful one.
    await Promise.allSettled([sync.revoke(id), vault.revoke(id)]);
    throw concealed(error);
  }
  const current = await inspect(sync, vault);
  check(current.visible.state === "active" && current.vaultId === id);
  return { ok: true, revision: current.visible.revision };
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
