// Only the named management binding supplies a connection. Neither Pateat
// actions nor raw field selectors are part of this protocol.
import * as v from "valibot";
import { searchFilter } from "../filter.mjs";
import { openProvider, scanLimit } from "../provider.mjs";
import { check, concealed, exact, fingerprint } from "../wire.mjs";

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

function makeReply(snapshot, request, data, { items, scanned, unopened }) {
  // Count omissions in the entire verified envelope before slicing or
  // filtering. A later omission must be visible even on an empty first page.
  // An item that does not open is known only once it was tried, in a search.
  const unsupportedCount = data.unavailableItems.length + (request.op === "search" ? unopened : 0);
  if (request.op === "item") {
    check(items.length === 1 && items[0].id === request.id);
    check(request.totp || items[0].totp === null);
    // Only the history needs these names. They come with the copies.
    const { repeated: _repeated, ...item } = items[0];
    return { snapshot, unsupportedCount, item };
  }
  const { offset } = request;
  const source = request.op === "folders" ? data.encryptedMetadata.folders : data.ciphers;
  const total = source.length;
  check(offset < total || (offset === 0 && total === 0));
  const page = { snapshot, unsupportedCount, offset, total };
  if (request.op === "folders") {
    check(items.length === Math.min(64, total - offset));
    for (const [index, item] of items.entries()) {
      check(item.id === source[offset + index].id.toLowerCase());
    }
    return { ...page, items };
  }
  // A search stops early only when its rows are full.
  const size = Math.min(scanLimit, total - offset);
  check(Number.isSafeInteger(scanned) && scanned <= size);
  check(items.length === 0 ? scanned === size : scanned >= items.length);
  check(Number.isSafeInteger(unopened) && unopened >= 0 && unopened <= size);
  check(items.length <= (request.filter.limit ?? 100));
  // The rows that the search kept, in the order of the scanned items.
  const found = source.slice(offset, offset + scanned).map(({ id }) => id.toLowerCase());
  const rows = new Set(items.map(({ id }) => id));
  check(found.filter((id) => rows.has(id)).join() === [...rows].join());
  check(rows.size === items.length);
  return { ...page, next: offset + scanned, items };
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

/** Answers one read from a state. `confirm` has the last word before it leaves. */
export async function manage(deps, request, clock = Date.now) {
  return (await readWith(deps, request, [], clock)).reply;
}

/**
 * The same with kept copies of the item that `request` reads. Also gives the views
 * of the copies, and the `current` view that can be compared with them.
 */
export async function readWith(
  { state, confirm, openSnapshot },
  request,
  copies,
  clock = Date.now,
) {
  try {
    const read = structuredClone(request);
    validateRequest(read);
    const { data, enrollment } = state;
    const snapshot = await snapshotOf(state);
    check(read.snapshot === null || read.snapshot === snapshot, "stale snapshot");
    const selection =
      read.op === "item"
        ? { op: read.op, item: read.id, totp: read.totp, nowMs: read.totp ? clock() : 0, copies }
        : { op: read.op, offset: read.offset, filter: read.filter };
    const provider = await openProvider(openSnapshot, data, enrollment, selection);
    let reply;
    try {
      reply = makeReply(snapshot, read, data, provider);
    } finally {
      provider.close();
    }
    check(new TextEncoder().encode(JSON.stringify(reply)).byteLength <= 2 * 1024 * 1024);
    confirm(state);
    if (reply.item?.totp != null) checkCode(reply.item.totp, clock());
    return { reply, current: provider.items[0], views: provider.copies };
  } catch (error) {
    // Discard errors from the SDK and parsers before RPC.
    throw concealed(error);
  }
}
