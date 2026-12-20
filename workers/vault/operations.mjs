import { check, exact, identifier, parse, fingerprint, stampOf, sameStamp } from "../wire.mjs";
import { openProvider, readField, signSelection } from "../provider.mjs";
import { cipherFieldEvidence } from "pateat/apps/extension/src/connections/field-evidence";

// CONTROL is a private, independent enrollment and revocation authority. This
// release exercises its contract with an isolated test double only. Missing
// bindings, incomplete publications and ambiguous freshness all deny access.
export function validateRecord(record, connectionId) {
  check(record.active === true && record.connectionId === connectionId);
  check(record.enrollment.metadata.connectionId === connectionId);
  check(record.userId === record.enrollment.metadata.userId);
  identifier(record.userId);
  stampOf(record);
  check(typeof record.digest === "string" && /^[a-f0-9]{64}$/u.test(record.digest));
}
export async function openVerified(openSnapshot, record, ciphertext, selection) {
  check((await fingerprint(ciphertext)) === record.digest);
  const data = parse(ciphertext, 16 * 1024 * 1024);
  const provider = await openProvider(openSnapshot, data, record.enrollment, selection);
  return { provider, data };
}

// Only the already authorized ciphertext and generation can be staged. The
// authority owns the atomic compare-and-publish and consumes the pending ticket.
export async function publish(control, openSnapshot, connectionId, stamp, ciphertext) {
  identifier(connectionId);
  const pending = await control.pending(connectionId);
  validateRecord(pending, connectionId);
  sameStamp(stamp, pending);
  const { provider } = await openVerified(openSnapshot, pending, ciphertext);
  provider.close();
  return (await control.commit(connectionId, stamp, pending.digest, ciphertext)) === true;
}

function parseRequest(raw, assertion) {
  const request = parse(raw, 8192);
  exact(request, ["v", "id", "connectionId", "userId", "stamp", "action"]);
  check(request.v === 1);
  for (const id of [request.id, request.connectionId, request.userId]) identifier(id);
  const { action } = request;
  if (action.op === "catalog") {
    exact(action, ["op", "offset"]);
    check(Number.isSafeInteger(action.offset) && action.offset >= 0 && action.offset < 10000);
    check((action.offset === 0) === (request.stamp === null));
  } else {
    identifier(action.item);
    if (action.op === "field") {
      exact(action, ["op", "item", "slot", "code"]);
      check(
        typeof action.code === "boolean" &&
          typeof action.slot === "string" &&
          /^(?:login\.(?:username|password|totp-code)|custom\.(?:0|[1-9]\d{0,3}))$/u.test(
            action.slot,
          ),
      );
    } else {
      exact(action, ["op", "item", "credential"]);
      check(action.op === "assertion" && typeof action.credential === "string");
      const input = parse(assertion, 128 * 1024);
      exact(input, ["origin", "request", "policy", "userActivation", "credentialId"]);
      exact(input.policy, ["presence", "verification"]);
      check(input.credentialId === action.credential);
      return { request, input };
    }
  }
  check(assertion === undefined);
  return { request };
}

async function handle(provider, data, action, input, binding, clock) {
  if (action.op === "catalog") {
    const { offset } = action;
    const total = data.ciphers.length;
    check(offset < total || (offset === 0 && total === 0));
    const items = [];
    let size = 0;
    for (const [index, item] of provider.items.entries()) {
      const cipher = data.ciphers[offset + index];
      check(cipher.id.toLowerCase() === item.id);
      const metadata = { ...item, ...(await cipherFieldEvidence(cipher)) };
      size += new TextEncoder().encode(JSON.stringify(metadata)).byteLength;
      if (size > 1024 * 1024) break;
      items.push(metadata);
    }
    check(items.length > 0 || total === 0);
    return { kind: "page", offset, total, items, uriContext: provider.uriContext };
  }
  if (action.op === "field")
    return readField(provider, action.item, action.slot, action.code, clock());
  return signSelection(provider, binding, action.item, input);
}

export async function exchange(control, openSnapshot, raw, assertion, clock = Date.now) {
  const { request, input } = parseRequest(raw, assertion);
  const { v, id, connectionId, userId, action } = request;
  const record = await control.current(connectionId);
  validateRecord(record, connectionId);
  check(record.userId === userId);
  const stamp = stampOf(record);
  if (action.op !== "catalog" || action.offset !== 0) sameStamp(request.stamp, record);
  const { provider, data } = await openVerified(openSnapshot, record, record.ciphertext, action);
  try {
    const binding = { connectionId, userId, snapshotId: record.snapshotId };
    const result = await handle(provider, data, action, input, binding, clock);
    const reply = JSON.stringify({ v, id, connectionId, userId, stamp, result });
    check(new TextEncoder().encode(reply).byteLength <= 2 * 1024 * 1024);
    check((await control.confirm(connectionId, stamp, record.digest)) === true);
    return reply;
  } finally {
    provider.close();
  }
}
