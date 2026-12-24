import { enrollProvider } from "./provider.mjs";
import { binding, connectionId, live } from "../workers/ticket.mjs";
import { check, exact, fingerprint, serverEnvironment } from "../workers/wire.mjs";
import { recipient, seal } from "../workers/protection.mjs";
import { unsealResponse } from "../workers/response-packet.mjs";

// This state belongs to one top-level owner document. A stale tab cannot
// revoke or replace the connection changed by another tab.
let observed;
let version = 0;
function trusted() {
  check(
    location.protocol === "https:" &&
      globalThis.isSecureContext &&
      window.top === window &&
      !navigator.serviceWorker?.controller,
  );
}

async function call(message, signal) {
  trusted();
  const result = await fetch("/enroll/api", {
    method: "POST",
    credentials: "same-origin",
    mode: "same-origin",
    redirect: "error",
    cache: "no-store",
    referrerPolicy: "no-referrer",
    headers: { "Content-Type": "application/json", "X-Recludat-Owner": "v1" },
    body: JSON.stringify(message),
    signal,
  });
  check(result.status === 200 && result.headers.get("content-type") === "application/json");
  return await result.json();
}
export async function registrationState() {
  const current = ++version;
  observed = undefined;
  const result = await call({ op: "state" });
  exact(result, ["state", "revision", "vaultwarden"]);
  check(["empty", "active", "incomplete"].includes(result.state));
  check(typeof result.revision === "string" && /^[0-9a-f]{64}$/u.test(result.revision));
  if (result.vaultwarden !== null)
    check(serverEnvironment(result.vaultwarden).kind === "self-hosted");
  check(current === version);
  observed = result;
  return { state: result.state, vaultwarden: result.vaultwarden };
}
export async function revoke() {
  check(observed && observed.state !== "empty");
  const { revision } = observed;
  version++;
  observed = undefined;
  const result = await call({ op: "revoke", revision });
  return result.ok === true;
}
export async function savedVersions() {
  const result = await call({ op: "versions" });
  exact(result, ["count"]);
  check(Number.isSafeInteger(result.count) && result.count >= 0);
  return result.count;
}
export async function deleteVersions() {
  return (await call({ op: "clear-versions" })).ok === true;
}

export async function register(input, { signal, challenge, onCommit }) {
  try {
    trusted();
    check(observed?.state === "empty" && !signal.aborted);
    const { revision, vaultwarden } = observed;
    const current = ++version;
    observed = undefined;
    exact(input, ["email", "password", "server"]);
    const { server } = input;
    // Sync offers at most one Vaultwarden server and never one typed here.
    const vaultwardenOrigin = vaultwarden ?? undefined;
    check(serverEnvironment(server).kind === "cloud" || server === vaultwardenOrigin);
    const response = await fetch("/enroll/provider.wasm", {
      cache: "no-store",
      mode: "same-origin",
      credentials: "same-origin",
      redirect: "error",
      referrerPolicy: "no-referrer",
      signal,
    });
    check(response.status === 200);
    const module = await WebAssembly.compileStreaming(response);
    check(current === version && !signal.aborted);
    const { ticket, syncKey, vaultKey } = await call({ op: "start", server, revision }, signal);
    const { id } = ticket;
    live(ticket, id);
    check(ticket.server === server && syncKey.x !== vaultKey.x);
    let sequence = 0;
    async function relay(request, abort) {
      const index = sequence++;
      const { privateKey, publicKey: replyKey } = await recipient();
      const payload = await seal(syncKey, "sync", binding(ticket, "relay-" + index), {
        replyKey,
        request,
      });
      const { packet } = await call({ op: "relay", id, index, payload }, abort);
      return await unsealResponse(privateKey, binding(ticket, "response-" + index), packet);
    }
    const { enrollment, session, prepared } = await enrollProvider(
      { module, connectionId, server, email: input.email, password: input.password },
      { challenge, signal, relay, vaultwardenOrigin },
    );
    input.password = "";
    const digest = await fingerprint(JSON.stringify(prepared));
    const context = binding(ticket, "stage");
    const [sync, vault] = await Promise.all([
      seal(syncKey, "sync", context, { session, digest }),
      seal(vaultKey, "vault", context, { enrollment, digest }),
    ]);
    live(ticket, id);
    check(current === version && !signal.aborted);
    onCommit?.();
    const result = await call({ op: "finish", id, sync, vault }, signal);
    return (
      current === version &&
      result.ok === true &&
      (await registrationState()).state === "active" &&
      result.revision === observed.revision
    );
  } catch {
    throw new Error("unavailable");
  } finally {
    input.password = "";
  }
}
