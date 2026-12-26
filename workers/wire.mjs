// A service binding chooses the caller's capabilities. No "consumer", URL,
// bearer token, or origin field selects an entrypoint.
export function check(ok, reason) {
  if (!ok) throw unavailable(reason);
}

// Callers see the same error for every failure. The reason stays beside it in
// this isolate, for the log alone, and no answer or RPC call carries it.
const reasons = new WeakMap();
/** `reason` is a text of this repository. For a caught error use `concealed`. */
export function unavailable(reason = "check failed") {
  const error = new Error("unavailable");
  reasons.set(error, reason);
  return error;
}
/** The error for callers in place of the one that was caught, whatever it was. */
export const concealed = (error) => unavailable(reasonOf(error));
// Only the kind of a foreign error. Its message can quote what it failed on.
export function reasonOf(error) {
  // The only text that the WASM module throws.
  if (error === "provider-refused") return error;
  if (!(error instanceof Error)) return "not an error";
  const reason = reasons.get(error);
  if (reason !== undefined) return reason;
  // Cloudflare sets these on errors of its own and of a called object.
  const marks = ["remote", "retryable", "overloaded"].filter((mark) => error[mark] === true);
  // jose takes its names from classes, which the build renames. Its codes stay.
  const names = [error.code, error.name].filter((name) => typeof name === "string");
  const name = names.find((name) => /^(?:ERR_[A-Z_]{1,60}|[A-Z][A-Za-z]{1,40})$/u.test(name));
  return [name ?? "Error", ...marks].join(" ");
}
/** Names the part of the work that failed. */
export async function step(name, run) {
  try {
    return await run();
  } catch (error) {
    throw unavailable(name + ": " + reasonOf(error));
  }
}
/** The data of a result, whose error has only codes and numbers of its own. */
export function dataOf(result) {
  if (result?.ok) return result.data;
  const { code, status, check: failed } = result?.error ?? {};
  throw unavailable([code ?? "no result", status, failed].filter(Boolean).join(" "));
}
export function exact(value, keys) {
  check(
    value &&
      typeof value === "object" &&
      !Array.isArray(value) &&
      Object.keys(value).length === keys.length &&
      keys.every((key) => Object.hasOwn(value, key)),
  );
}
export function identifier(value) {
  check(typeof value === "string" && /^[a-zA-Z0-9._:-]{1,128}$/u.test(value));
}
// The provider's server is a region of Bitwarden's cloud or the exact HTTPS
// origin of the owner's Vaultwarden server. The owner page alone names it.
export function serverEnvironment(server) {
  if (server === "cloud-us") return { kind: "cloud", region: "us" };
  if (server === "cloud-eu") return { kind: "cloud", region: "eu" };
  check(typeof server === "string" && server.length <= 2048);
  check(/^https:\/\/[^*]+$/u.test(server) && URL.parse(server)?.origin === server);
  return { kind: "self-hosted", baseUrl: server };
}
// What the owner page shows about the connected account.
export function accountLabel(value) {
  exact(value, ["email", "server"]);
  check(typeof value.email === "string" && value.email.length > 0 && value.email.length <= 320);
  serverEnvironment(value.server);
}
export function stampOf(record) {
  identifier(record.snapshotId);
  identifier(record.keyGeneration);
  return { snapshotId: record.snapshotId, keyGeneration: record.keyGeneration };
}
export function sameStamp(stamp, record) {
  exact(stamp, ["snapshotId", "keyGeneration"]);
  const same = stamp.snapshotId === record.snapshotId;
  check(same && stamp.keyGeneration === record.keyGeneration, "stale snapshot");
}
export function parse(raw, limit) {
  check(typeof raw === "string" && raw.length <= limit);
  return JSON.parse(raw);
}
export function envelopeBytes(text) {
  check(typeof text === "string" && text.length <= 16 * 1024 * 1024);
  const bytes = new TextEncoder().encode(text);
  check(bytes.byteLength <= 16 * 1024 * 1024);
  return bytes;
}
export async function fingerprint(text) {
  const digest = await crypto.subtle.digest("SHA-256", envelopeBytes(text));
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}
