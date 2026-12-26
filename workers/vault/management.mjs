// Only the named management binding supplies a connection. Neither Pateat
// actions nor raw field selectors are part of this protocol.
import * as v from "valibot";
import { searchFilter } from "../filter.mjs";
import { scanLimit } from "../provider.mjs";
import { shownField } from "../visible.mjs";
import { check, concealed, exact, fingerprint, identifier, stampOf } from "../wire.mjs";
import { openVerified, validateRecord } from "./operations.mjs";
import { search } from "./search.mjs";

const uuid = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/u;

function validateRequest(request) {
  const { op, snapshot, offset } = request;
  check(snapshot === null || (typeof snapshot === "string" && /^[a-f0-9]{64}$/u.test(snapshot)));
  if (op === "item") {
    exact(request, ["op", "snapshot", "id", "totp"]);
    check(typeof request.id === "string" && uuid.test(request.id));
    check(typeof request.totp === "boolean");
    return;
  }
  if (op === "search") {
    exact(request, ["op", "snapshot", "offset", "filter"]);
    v.parse(searchFilter, request.filter);
  } else {
    exact(request, ["op", "snapshot", "offset"]);
    check(op === "folders");
  }
  check(Number.isSafeInteger(offset) && offset >= 0 && offset < 10000);
  check(offset === 0 || snapshot !== null);
}

function makeReply(snapshot, request, data, items) {
  // Count omissions in the entire verified envelope before slicing or
  // filtering. A later omission must be visible even on an empty first page.
  // Null stands for an item that does not open, known only once it was tried.
  const unopened = items.filter((item) => item === null).length;
  const unsupportedCount = data.unavailableItems.length + unopened;
  if (request.op === "item") {
    check(items.length === 1 && items[0].id === request.id);
    check(request.totp || items[0].totp === null);
    const [item] = items;
    const fields = item.fields.map(shownField);
    return { snapshot, unsupportedCount, item: { ...item, fields } };
  }
  const { offset } = request;
  const source = request.op === "folders" ? data.encryptedMetadata.folders : data.ciphers;
  const total = source.length;
  check(offset < total || (offset === 0 && total === 0));
  const scan = request.op === "search" ? scanLimit : 64;
  check(items.length === Math.min(scan, total - offset));
  for (const [index, item] of items.entries()) {
    check(item === null || item.id === source[offset + index].id.toLowerCase());
  }
  const page = { snapshot, unsupportedCount, offset, total };
  if (request.op === "folders") return { ...page, items };
  const { rows, scanned } = search(items, request.filter);
  return { ...page, next: offset + scanned, items: rows };
}

function checkCode(code, now) {
  check(Number.isSafeInteger(now) && now >= 0);
  check(typeof code.value === "string" && /^[0-9]{6,10}$/u.test(code.value));
  check(Number.isSafeInteger(code.period) && code.period > 0 && code.period <= 86400);
  const period = code.period * 1000;
  check(Number.isSafeInteger(code.validUntilMs));
  check(code.validUntilMs === (Math.floor(now / period) + 1) * period);
}

// The opaque name of one account state for an MCP client.
export function snapshotOf({ keyGeneration, snapshotId }) {
  return fingerprint(JSON.stringify([keyGeneration, snapshotId]));
}

export async function manage(control, openSnapshot, connectionId, request, clock = Date.now) {
  try {
    identifier(connectionId);
    const read = structuredClone(request);
    validateRequest(read);
    const record = await control.current(connectionId);
    validateRecord(record, connectionId);
    const stamp = stampOf(record);
    const snapshot = await snapshotOf(stamp);
    check(read.snapshot === null || read.snapshot === snapshot, "stale snapshot");
    const selection =
      read.op === "item"
        ? { op: read.op, item: read.id, totp: read.totp, nowMs: read.totp ? clock() : 0 }
        : { op: read.op, offset: read.offset };
    const { provider, data } = await openVerified(
      openSnapshot,
      record,
      record.ciphertext,
      selection,
    );
    let reply;
    try {
      reply = makeReply(snapshot, read, data, provider.items);
    } finally {
      provider.close();
    }
    check(new TextEncoder().encode(JSON.stringify(reply)).byteLength <= 2 * 1024 * 1024);
    check((await control.confirm(connectionId, stamp, record.digest)) === true);
    if (reply.item?.totp != null) checkCode(reply.item.totp, clock());
    return reply;
  } catch (error) {
    // Discard errors from the SDK, the authority and parsers before RPC.
    throw concealed(error);
  }
}
