// One typed change of the personal vault for the MCP Worker. Each call names
// the snapshot of the client's last read, encrypts here, is sent once by Sync
// and is judged by a fresh read. Errors never say more than a fixed reason.
import { contentOf, digestOf, updateOf } from "../cipher.mjs";
import { encryptChange } from "../provider.mjs";
import { connectionId } from "../ticket.mjs";
import { check, exact, fingerprint, stampOf } from "../wire.mjs";
import { freshAccount, renewSnapshot } from "./account.mjs";
import { snapshotOf } from "./management.mjs";

const uuid = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/u;
// Sync gives up after 30 seconds. A request that still has no effect after
// this time never reached the provider or was dropped there.
const lostMs = 60_000;

function isId(value) {
  return typeof value === "string" && uuid.test(value);
}

function isText(value, max, min = 0) {
  return (
    typeof value === "string" &&
    value.length >= min &&
    value.length <= max &&
    value.isWellFormed() &&
    !value.includes("\0")
  );
}

function isWebUri(value) {
  if (!isText(value, 2000, 1)) return false;
  const url = URL.parse(value);
  return (
    /^https?:$/u.test(url?.protocol) && Boolean(url.hostname) && !url.username && !url.password
  );
}

const item = { id: isId };
const fields = {
  "create-login": {
    name: (value) => isText(value, 200, 1),
    username: (value) => value === null || isText(value, 320, 1),
    uris: (value) => Array.isArray(value) && value.length <= 10 && value.every(isWebUri),
    notes: (value) => value === null || isText(value, 5000, 1),
    folderId: (value) => value === null || isId(value),
    password: (value) => {
      exact(value, ["length", "uppercase", "lowercase", "digits", "symbols"]);
      const { length, ...classes } = value;
      const chosen = Object.values(classes);
      return (
        Number.isInteger(length) &&
        length >= 8 &&
        length <= 128 &&
        chosen.every((used) => typeof used === "boolean") &&
        chosen.includes(true)
      );
    },
  },
  "create-folder": { name: (value) => isText(value, 200, 1) },
  "add-field": {
    ...item,
    name: (value) => isText(value, 200, 1),
    type: (value) => value === "text" || value === "boolean",
    value: (value) => isText(value, 2000),
  },
  move: { ...item, folderId: (value) => value === null || isId(value) },
  archive: item,
  unarchive: item,
  trash: item,
  restore: item,
};

// The hosted provider's limits for encrypted text. It would reject a longer
// value after the request was sent.
const limits = { name: 1000, username: 1000, notes: 10_000, uri: 10_000, value: 5000 };

function tooLong(value, name) {
  if (typeof value === "string") return value.length > (limits[name] ?? 500_000);
  if (value === null || typeof value !== "object") return false;
  return Object.entries(value).some(([key, entry]) => tooLong(entry, key));
}

function validate(request) {
  const { op, snapshot, args } = request;
  exact(request, ["op", "snapshot", "args"]);
  check(typeof op === "string" && Object.hasOwn(fields, op));
  check(typeof snapshot === "string" && /^[0-9a-f]{64}$/u.test(snapshot));
  const rules = fields[op];
  exact(args, Object.keys(rules));
  check(Object.entries(rules).every(([name, valid]) => valid(args[name]) === true));
  if (args.type === "boolean") check(args.value === "true" || args.value === "false");
}

// How each operation shows in the encrypted account. `rest` leaves out what
// the operation itself may change. Everything else must stay the same.
const single = {
  move: {
    ignored: ["folderId"],
    done: (found, { folderId }) => (found.folderId ?? null) === folderId,
  },
  archive: { ignored: ["archivedDate"], done: (found) => found.archivedDate != null },
  unarchive: { ignored: ["archivedDate"], done: (found) => found.archivedDate == null },
  trash: { ignored: ["deletedDate"], done: (found) => found.deletedDate != null },
  restore: { ignored: ["deletedDate"], done: (found) => found.deletedDate == null },
};

function rest(found, ignored) {
  return digestOf(contentOf(found, ["revisionDate", ...ignored]));
}

function markOf({ key, name, data }) {
  return digestOf([key ?? null, name ?? null, data ?? null]);
}

function byId(data, id) {
  return data.ciphers.find((entry) => entry.id.toLowerCase() === id);
}

async function trace(entry, data) {
  if (entry.op === "create-folder") {
    for (const { id, name } of data.encryptedMetadata.folders)
      if ((await digestOf(name)) === entry.mark) return { id: id.toLowerCase(), same: true };
    return null;
  }
  if (entry.op === "create-login") {
    for (const found of data.ciphers)
      if ((await markOf(found)) === entry.mark) return { id: found.id.toLowerCase(), same: true };
    return null;
  }
  const found = byId(data, entry.id);
  if (!found) return null;
  if (entry.op === "add-field") {
    // The provider stores the prepared content as it was sent.
    const marks = await Promise.all([found.data ?? null, ...(found.fields ?? [])].map(digestOf));
    if (!marks.includes(entry.mark)) return null;
    return { id: entry.id, same: (await rest(found, [])) === entry.after };
  }
  const { ignored, done } = single[entry.op];
  if (!done(found, entry)) return null;
  return { id: entry.id, same: (await rest(found, ignored)) === entry.after };
}

function idsOf(op, data) {
  const list = op === "create-folder" ? data.encryptedMetadata.folders : data.ciphers;
  return digestOf(list.map(({ id }) => id));
}

// Another client's edit encrypts an item anew and erases the trace. Only an
// untouched item, or a list without any new entry, proves that nothing came.
async function untouched(entry, data) {
  if (entry.op.startsWith("create-")) return (await idsOf(entry.op, data)) === entry.base;
  const found = byId(data, entry.id);
  return Boolean(found) && (await digestOf(contentOf(found))) === entry.base;
}

// Everything that a client can read apart from the one changed object.
function others(data, id) {
  const { ciphers, encryptedMetadata } = data;
  const other = (entry) => entry.id.toLowerCase() !== id;
  return digestOf({
    ...data,
    ciphers: ciphers.filter(other).map((entry) => contentOf(entry)),
    encryptedMetadata: { ...encryptedMetadata, folders: encryptedMetadata.folders.filter(other) },
  });
}

// Decide what a sent change did from the provider's own fresh data. Only an
// unknown result stays open.
async function settle(entry, data, now) {
  if (entry.status !== "unknown") return entry;
  const found = await trace(entry, data);
  if (found) return { ...entry, id: found.id, status: found.same ? "done" : "conflict" };
  if (entry.answer === "accepted") return { ...entry, status: "conflict" };
  if (entry.answer === "rejected") return { ...entry, status: "not-applied" };
  if (now - entry.sentAt < lostMs) return entry;
  return { ...entry, status: (await untouched(entry, data)) ? "not-applied" : "conflict" };
}

function refuse(reason) {
  return { refused: reason };
}

function admitItem(op, found) {
  if (!found) return refuse("not-found");
  if (found.organizationId || !found.edit) return refuse("not-personal");
  const trashed = found.deletedDate != null;
  if (trashed && !["trash", "restore"].includes(op)) return refuse("in-trash");
  return null;
}

async function prepareItem({ op, args }, data, encrypt) {
  const found = byId(data, args.id);
  const problem = admitItem(op, found);
  if (problem) return problem;
  if (args.folderId && !hasFolder(data, args.folderId)) return refuse("folder-not-found");
  const base = await digestOf(contentOf(found));
  if (op !== "add-field") {
    const { ignored, done } = single[op];
    if (done(found, args)) return { unchanged: args.id };
    const target = op === "move" ? { folderId: args.folderId } : {};
    return {
      change: { op, id: args.id, base, ...target },
      entry: { id: args.id, base, after: await rest(found, ignored), ...target },
    };
  }
  const { name, type, value } = args;
  const result = await encrypt({ op, name, type, value }, found);
  if (result.refused) return result;
  if (tooLong(result.field ?? { data: result.sealed })) return refuse("too-long");
  const next = result.field
    ? { fields: [...(found.fields ?? []), result.field] }
    : { data: result.sealed };
  const body = { ...updateOf(found, next), encryptedByKeyId: result.encryptedByKeyId };
  return {
    change: { op: "update", id: args.id, base, body },
    entry: {
      id: args.id,
      base,
      after: await rest({ ...found, ...next }, []),
      mark: await digestOf(result.field ?? next.data),
    },
  };
}

function hasFolder(data, id) {
  return data.encryptedMetadata.folders.some((folder) => folder.id.toLowerCase() === id);
}

async function prepare(request, data, encrypt) {
  const { op, args } = request;
  if (op === "create-login") {
    if (args.folderId && !hasFolder(data, args.folderId)) return refuse("folder-not-found");
    const now = new Date().toISOString();
    const { request: body } = await encrypt({ op, ...args, now });
    if (tooLong(body)) return refuse("too-long");
    return {
      change: { op, body },
      entry: { id: null, base: await idsOf(op, data), mark: await markOf(body) },
    };
  }
  if (op === "create-folder") {
    const { folders } = data.encryptedMetadata;
    const result = await encrypt({ op, name: args.name, folders });
    if (result.refused) return result;
    const { request: body } = result;
    if (tooLong(body)) return refuse("too-long");
    return {
      change: { op, body },
      entry: { id: null, base: await idsOf(op, data), mark: await digestOf(body.name) },
    };
  }
  return await prepareItem(request, data, encrypt);
}

// Sync answers "refused" and these reasons before it sends anything.
const unsent = { refused: "not-sent", changed: "changed", incomplete: "unsupported-item" };

function outcome(status, id, snapshot = null, reason = null) {
  return { status, reason, id, snapshot };
}

// Read the account again and settle earlier changes with it.
async function look({ store, journal, source, openSnapshot }, clock) {
  // The provider's data can be older than the end of this read.
  const now = clock();
  const { control, sourceId } = await freshAccount(store, source, openSnapshot);
  const record = control.current(connectionId);
  let stamp = stampOf(record);
  // A change needs the source generation of an up-to-date Sync.
  check(sourceId && (await control.confirm(connectionId, stamp, record.digest)));
  const data = JSON.parse(record.ciphertext);
  const id = record.keyGeneration;
  const prior = await journal.load(id);
  const entries = await Promise.all(prior.map((entry) => settle(entry, data, now)));
  if (entries.some((entry, index) => entry !== prior[index])) {
    // Without a visible effect the account can be as it was. A retry needs
    // another snapshot, because the old one names this result.
    if (entries.some((entry, index) => entry !== prior[index] && entry.status !== "done"))
      stamp = await renewSnapshot(store, id);
    await journal.save(store, id, entries, now);
  }
  return { record, sourceId, data, entries, id, snapshot: await snapshotOf(stamp) };
}

async function attempt(deps, request, intent, progress, clock) {
  const { store, journal, source, prepareChange } = deps;
  const { op, args, snapshot: expected } = request;
  const target = args.id ?? null;
  const before = await look(deps, clock);
  const { record, data, entries, id, snapshot } = before;

  // The same arguments always mean the same change. Report its result, and
  // never send it a second time.
  const repeated = entries.find((entry) => entry.intent === intent && entry.expected === expected);
  if (repeated) return outcome(repeated.status, repeated.id);
  const open = entries.filter((entry) => entry.status === "unknown");
  const same = open.find((entry) => entry.intent === intent);
  if (same) return outcome("unknown", same.id);
  if (target && open.some((entry) => entry.id === target))
    return outcome("refused", target, null, "change-pending");
  // Do not return the current snapshot. The client has to read what it names.
  if (snapshot !== expected) return outcome("refused", target, null, "stale-snapshot");

  const encrypt = (change, found) =>
    encryptChange(prepareChange, data, record.enrollment, change, found);
  const plan = await prepare(request, data, encrypt);
  if (plan.refused) return outcome("refused", target, snapshot, plan.refused);
  if (plan.unchanged) return outcome("unchanged", target, snapshot);

  const sentAt = clock();
  const entry = {
    ...plan.entry,
    intent,
    expected,
    op,
    sentAt,
    answer: "unknown",
    status: "unknown",
  };
  await journal.save(store, id, [entry, ...entries], sentAt);
  let answer = "unknown";
  progress.sent = true;
  try {
    answer = await source.submit(id, record.digest, before.sourceId, plan.change);
  } catch {
    // The request may have left. Only a fresh read can tell.
  }
  if (Object.hasOwn(unsent, answer)) {
    await journal.save(store, id, entries, clock());
    return outcome("refused", target, null, unsent[answer]);
  }
  if (answer !== "accepted" && answer !== "rejected") answer = "unknown";
  await journal.save(store, id, [{ ...entry, answer }, ...entries], clock());
  const after = await look(deps, clock);
  const settled = after.entries.find(
    (item) => item.intent === intent && item.expected === expected,
  );
  const { status, id: changed } = settled;
  // The new snapshot names the whole account. Return it only if nothing else
  // changed, because the client has not seen anything else.
  const seen =
    status === "done" && (await others(data, changed)) === (await others(after.data, changed));
  return outcome(status, changed, seen ? after.snapshot : null);
}

export async function changeAccount(deps, input, clock = Date.now) {
  const { store, journal } = deps;
  const request = structuredClone(input);
  try {
    validate(request);
  } catch {
    return outcome("refused", null, null, "invalid-request");
  }
  const { op, args, snapshot } = request;
  const intent = await fingerprint(JSON.stringify(canonicalArgs(op, args)));
  const progress = { sent: false };
  try {
    return await attempt(deps, request, intent, progress, clock);
  } catch {
    if (progress.sent) return outcome("unknown", args.id ?? null);
    // An earlier call with these arguments may have sent the change. Then the
    // journal still has it. Without an entry nothing has left.
    const entries = await journal.load(store.status().id);
    const entry = entries.find((item) => item.intent === intent && item.expected === snapshot);
    if (entry) return outcome("unknown", entry.id);
    return outcome("refused", args.id ?? null, null, "unavailable");
  }
}

function canonicalArgs(op, args) {
  return [op, ...Object.keys(fields[op]).map((name) => [name, ordered(args[name])])];
}

function ordered(value) {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return value;
  return Object.entries(value).sort(([left], [right]) => (left < right ? -1 : 1));
}
