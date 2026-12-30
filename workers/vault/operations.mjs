import {
  check,
  exact,
  identifier,
  parse,
  fingerprint,
  stampOf,
  sameStamp,
  step,
} from "../wire.mjs";
import { openProvider, readField, signSelection } from "../provider.mjs";
import { cipherFieldEvidence } from "../../packages/provider/src/field-evidence.ts";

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
// Pateat fills only from the first four item types and refuses a page with
// another one. The others hold no login, so its catalog leaves them out.
const forPateat = ({ type }) => type <= 4;

export async function openVerified(openSnapshot, record, ciphertext, selection) {
  check((await fingerprint(ciphertext)) === record.digest);
  const data = parse(ciphertext, 16 * 1024 * 1024);
  if (selection?.op === "catalog") data.ciphers = data.ciphers.filter(forPateat);
  const provider = await step("open", () =>
    openProvider(openSnapshot, data, record.enrollment, selection),
  );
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

// A login's own fields, a card's, an identity's phone number and custom fields.
const slotName =
  /^(?:login\.(?:username|password|totp-code)|card\.(?:cardholderName|brand|number|expMonth|expYear|code)|identity\.phone|custom\.(?:0|[1-9]\d{0,3}))$/u;

export function parseRequest(raw, assertion) {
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
          slotName.test(action.slot),
      );
    } else {
      exact(action, ["op", "item", "credential"]);
      check(action.op === "assertion" && typeof action.credential === "string");
      const input = parse(assertion, 128 * 1024);
      const { relatedRpId, ...required } = input;
      exact(required, ["origin", "request", "policy", "userActivation", "credentialId"]);
      check(!("relatedRpId" in input) || typeof relatedRpId === "string");
      exact(input.policy, ["presence", "verification"]);
      check(input.credentialId === action.credential);
      return { request, input };
    }
  }
  check(assertion === undefined);
  return { request };
}

// The legacy exchange opens at most 64 records. A registered scan opens
// the whole account once and passes successive slices to the same encoder.
async function catalogPage(items, uriContext, data, offset) {
  const total = data.ciphers.length;
  check(offset < total || (offset === 0 && total === 0));
  const page = [];
  let size = 0;
  for (const [index, item] of items.entries()) {
    const cipher = data.ciphers[offset + index];
    check(cipher.id.toLowerCase() === item.id);
    const metadata = { ...item, ...(await cipherFieldEvidence(cipher)) };
    size += new TextEncoder().encode(JSON.stringify(metadata)).byteLength;
    if (size > 1024 * 1024) break;
    page.push(metadata);
  }
  check(page.length > 0 || total === 0);
  return { kind: "page", offset, total, items: page, uriContext };
}

// Verify every identity before publishing a change. Only retain the
// metadata and encrypted evidence inputs needed after the SDK closes.
export function catalogInput({ items, uriContext }, { ciphers }) {
  check(items.length === ciphers.length);
  // Null stands for an item of a newer type that does not open.
  const own = items.filter((_, index) => forPateat(ciphers[index]));
  const kept = ciphers.filter(forPateat);
  check(own.every((item, index) => kept[index].id.toLowerCase() === item.id));
  return { items: own, uriContext, ciphers: kept };
}

// The most items that the client accepts in one page.
const pageItems = 1000;

export async function catalogPages(data) {
  const { items, uriContext } = data;
  const pages = [];
  let offset = 0;
  do {
    const page = await catalogPage(
      items.slice(offset, offset + pageItems),
      uriContext,
      data,
      offset,
    );
    pages.push(page);
    offset += page.items.length;
  } while (offset < items.length);
  return pages;
}

export function encodeReply({ v, id, connectionId, userId }, stamp, result) {
  const reply = JSON.stringify({ v, id, connectionId, userId, stamp, result });
  check(new TextEncoder().encode(reply).byteLength <= 2 * 1024 * 1024);
  return reply;
}

async function handle(provider, data, action, input, binding, clock) {
  if (action.op === "catalog")
    return catalogPage(provider.items, provider.uriContext, data, action.offset);
  if (action.op === "field")
    return readField(provider, action.item, action.slot, action.code, clock());
  return signSelection(provider, binding, action.item, input, true);
}

export async function exchange(control, openSnapshot, raw, assertion, clock = Date.now) {
  const { request, input } = parseRequest(raw, assertion);
  const { connectionId, userId, action } = request;
  const record = await control.current(connectionId);
  validateRecord(record, connectionId);
  check(record.userId === userId);
  const stamp = stampOf(record);
  if (action.op !== "catalog" || action.offset !== 0) sameStamp(request.stamp, record);
  const { provider, data } = await openVerified(openSnapshot, record, record.ciphertext, action);
  try {
    const binding = { connectionId, userId, snapshotId: record.snapshotId };
    const result = await handle(provider, data, action, input, binding, clock);
    const reply = encodeReply(request, stamp, result);
    check((await control.confirm(connectionId, stamp, record.digest)) === true);
    if (result.kind === "otp") {
      // A confirmation may cross a code boundary in either direction.
      const now = clock();
      const until = result.validUntilMs;
      check(Number.isSafeInteger(now) && Number.isSafeInteger(until));
      check(now < until && now >= until - result.period * 1000);
    }
    return reply;
  } finally {
    provider.close();
  }
}
