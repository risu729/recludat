import * as v from "valibot";
import { enrollProvider } from "./provider.mjs";
import { digest } from "../workers/schemas.mjs";
import { connectionId, generation } from "../workers/ticket.mjs";
import { accountLabel, check, exact, serverEnvironment } from "../workers/wire.mjs";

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
  exact(result, ["state", "revision", "account"]);
  check(["empty", "active", "incomplete"].includes(result.state));
  check(v.is(digest, result.revision));
  if (result.account !== null) accountLabel(result.account);
  check(current === version);
  observed = result;
  return { state: result.state, account: result.account };
}
export async function revoke() {
  check(observed && observed.state !== "empty");
  const { revision } = observed;
  version++;
  observed = undefined;
  const result = await call({ op: "revoke", revision });
  return result.ok === true;
}
export async function savedHistory() {
  const result = await call({ op: "saved" });
  exact(result, ["versions", "changes"]);
  for (const count of Object.values(result)) check(Number.isSafeInteger(count) && count >= 0);
  return result;
}
export async function deleteHistory() {
  return (await call({ op: "clear-saved" })).ok === true;
}

// Rejects with "unreachable" if the server gave no usable first answer.
export async function register(input, { signal, challenge, onCommit }) {
  let pending;
  let reason = "unavailable";
  try {
    trusted();
    check(observed?.state === "empty" && !signal.aborted);
    const { revision } = observed;
    const current = ++version;
    observed = undefined;
    exact(input, ["email", "password", "server"]);
    const { server } = input;
    serverEnvironment(server);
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
    // Canceling waits for this answer, which says what to clear.
    const started = await call({ op: "start", server, revision });
    const { id } = started;
    ({ pending } = started);
    check(current === version && !signal.aborted);
    generation(id);
    let sequence = 0;
    async function relay(request, abort) {
      const index = sequence++;
      if (index === 0) reason = "unreachable";
      const { reply } = await call({ op: "relay", id, index, request }, abort);
      reason = "unavailable";
      return reply;
    }
    const unlocked = await enrollProvider(
      { module, connectionId, server, email: input.email, password: input.password },
      { challenge, signal, relay },
    );
    input.password = "";
    check(current === version && !signal.aborted);
    onCommit?.();
    pending = undefined;
    const result = await call({ op: "finish", id, ...unlocked }, signal);
    return (
      current === version &&
      result.ok === true &&
      (await registrationState()).state === "active" &&
      result.revision === observed.revision
    );
  } catch {
    // Nothing is stored before the commit. Clear this attempt, so that the
    // owner can correct an entry. Otherwise it stays until it expires.
    if (pending) await call({ op: "revoke", revision: pending }).catch(() => {});
    throw new Error(reason);
  } finally {
    input.password = "";
  }
}
