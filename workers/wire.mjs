// A service binding chooses the caller's capabilities. No "consumer", URL,
// bearer token, or origin field selects an entrypoint.
export function check(ok) {
  if (!ok) throw new Error("unavailable");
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
  check(stamp.snapshotId === record.snapshotId && stamp.keyGeneration === record.keyGeneration);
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
