// One typed change of the personal vault for the MCP Worker. Each call names
// the snapshot of the client's last read, encrypts here, is sent once and is
// judged by a fresh read. Errors never say more than a fixed reason.
import * as v from "valibot";
import { contentOf, digestOf, foldersOf } from "../cipher.mjs";
import { encryptChange } from "../provider.mjs";
import { log } from "../log.mjs";
import { changeRequest } from "../requests.mjs";
import { accountTypes } from "../values.mjs";
import { fingerprint } from "../wire.mjs";
import { lostMs } from "./journal.mjs";
import { snapshotOf } from "./management.mjs";

// These keep a copy of the whole item before they replace anything.
const kept = ["set-values", "edit-uris", "restore-values", "restore-uris"];
// So does this one with the folder.
const copied = [...kept, "rename-folder"];
// Each of these needs a name that no other folder has.
const naming = ["create-folder", "rename-folder"];

// How each operation shows in the encrypted account. `rest` leaves out what
// the operation itself may change. Everything else must stay the same.
const single = {
  move: {
    ignored: ["folderId"],
    done: (found, { folderId }) => (found.folderId ?? null) === folderId,
  },
  favorite: {
    ignored: ["favorite"],
    done: (found, { favorite }) => (found.favorite ?? false) === favorite,
  },
  archive: { ignored: ["archivedDate"], done: (found) => found.archivedDate != null },
  unarchive: { ignored: ["archivedDate"], done: (found) => found.archivedDate == null },
  trash: { ignored: ["deletedDate"], done: (found) => found.deletedDate != null },
  restore: { ignored: ["deletedDate"], done: (found) => found.deletedDate == null },
};

function rest(found, ignored) {
  return contentOf(found, ["revisionDate", ...ignored]);
}

function markOf({ key, name, data }) {
  return digestOf([key ?? null, name ?? null, data ?? null]);
}

function byId(data, id) {
  return data.ciphers.find((entry) => entry.id.toLowerCase() === id);
}

function folderOf(data, id) {
  return data.encryptedMetadata.folders.find((folder) => folder.id.toLowerCase() === id);
}

function trace(entry, data) {
  if (entry.op === "delete-folder")
    return folderOf(data, entry.id) ? null : { id: entry.id, same: true };
  if (entry.op === "create-folder") {
    for (const { id, name } of data.encryptedMetadata.folders)
      if (digestOf(name) === entry.mark) return { id: id.toLowerCase(), same: true };
    return null;
  }
  if (entry.op === "rename-folder") {
    const found = folderOf(data, entry.id);
    if (!found || digestOf(found.name) !== entry.mark) return null;
    return { id: entry.id, same: true };
  }
  if (entry.op.startsWith("create-")) {
    for (const found of data.ciphers)
      if (markOf(found) === entry.mark) return { id: found.id.toLowerCase(), same: true };
    return null;
  }
  const found = byId(data, entry.id);
  if (!found) return null;
  // The new ciphertext is unique. A partial match cannot tell what arrived.
  if (kept.includes(entry.op))
    return rest(found, []) === entry.after ? { id: entry.id, same: true } : null;
  if (entry.op === "add-field") {
    // The provider stores the prepared content as it was sent.
    const marks = [found.data ?? null, ...(found.fields ?? [])].map((part) => digestOf(part));
    if (!marks.includes(entry.mark)) return null;
    return { id: entry.id, same: rest(found, []) === entry.after };
  }
  const { ignored, done } = single[entry.op];
  if (!done(found, entry)) return null;
  return { id: entry.id, same: rest(found, ignored) === entry.after };
}

function idsOf(op, data) {
  const list = op === "create-folder" ? data.encryptedMetadata.folders : data.ciphers;
  return digestOf(list.map(({ id }) => id));
}

// Another client's edit encrypts an item anew and erases the trace. Only an
// untouched item, or a list without any new entry, proves that nothing came.
function untouched(entry, data) {
  if (entry.op.startsWith("create-")) return idsOf(entry.op, data) === entry.base;
  const found = entry.op.endsWith("-folder") ? folderOf(data, entry.id) : byId(data, entry.id);
  return Boolean(found) && contentOf(found) === entry.base;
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
function settle(entry, data, now) {
  if (entry.status !== "unknown") return entry;
  const found = trace(entry, data);
  if (found) return { ...entry, id: found.id, status: found.same ? "done" : "conflict" };
  if (entry.answer === "accepted") return { ...entry, status: "conflict" };
  if (entry.answer === "rejected") return { ...entry, status: "not-applied" };
  if (now - entry.sentAt < lostMs) return entry;
  return { ...entry, status: untouched(entry, data) ? "not-applied" : "conflict" };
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

// SDK code generation skips characters that no key contains. Require a
// complete key, so that an ordinary password cannot end up as one.
function isCodeKey(value) {
  let secret = value;
  if (/^otpauth:/iu.test(value)) {
    const url = URL.parse(value.toLowerCase());
    if (url?.hostname !== "totp") return false;
    secret = url.searchParams.get("secret") ?? "";
  } else if (/^steam:\/\//iu.test(value)) secret = value.slice(8);
  return /^[a-z2-7]{16,}=*$/iu.test(secret.replaceAll(/[\s-]/gu, ""));
}

function isDate(value) {
  if (!/^\d{4}-\d{2}-\d{2}$/u.test(value)) return false;
  try {
    return Boolean(Temporal.PlainDate.from(value));
  } catch {
    return false;
  }
}

function acceptable({ field, value }) {
  if (value === null) return field !== "name";
  if (field === "totp") return isCodeKey(value);
  // The forms that Bitwarden's own apps can show again.
  if (field === "expMonth") return /^(?:[1-9]|1[0-2])$/u.test(value);
  if (field === "expYear") return /^\d{4}$/u.test(value);
  if (field === "pin") return /^\d+$/u.test(value);
  if (field === "accountType") return accountTypes.includes(value);
  if (["dateOfBirth", "issueDate", "expirationDate"].includes(field)) return isDate(value);
  return true;
}

const named = ({ field, name }) => ({ field, name });
const uris = [{ field: "uris", name: null }];

// Build the private request of an operation that replaces values, and the
// list of what it writes.
async function overwrite({ op, args }, copies) {
  const now = new Date().toISOString();
  if (op === "set-values") {
    const { values, overwrite: allowed } = args;
    if (!values.every((entry) => entry.generate !== null || acceptable(entry)))
      return refuse("unsupported-value");
    return { request: { op, values, overwrite: allowed, now }, written: values.map(named) };
  }
  if (op === "edit-uris") {
    const { add, remove } = args;
    return { request: { op, add, remove, now }, written: uris };
  }
  const old = await copies.open(args.id, args.version);
  if (!old) return refuse("version-not-found");
  if (op === "restore-uris") return { request: { op, old, now }, written: uris };
  return { request: { op, old, targets: args.targets, now }, written: args.targets };
}

async function prepareOverwrite(input, found, base, encrypt, copies) {
  const { op, args } = input;
  const { request, written, refused } = await overwrite(input, copies);
  if (refused) return refuse(refused);
  const result = await encrypt(request, found);
  if (result.refused) return result;
  if (result.unchanged) return { unchanged: args.id };
  return {
    change: { op: "update", id: args.id, base, body: result.request },
    version: { id: crypto.randomUUID(), op, written, source: args.version ?? null },
    entry: { id: args.id, base, after: result.after, unique: result.unique },
  };
}

async function prepareItem({ op, args }, data, encrypt, copies) {
  const found = byId(data, args.id);
  const problem = admitItem(op, found);
  if (problem) return problem;
  if (args.folderId && !folderOf(data, args.folderId)) return refuse("folder-not-found");
  const base = contentOf(found);
  if (kept.includes(op)) return await prepareOverwrite({ op, args }, found, base, encrypt, copies);
  if (op !== "add-field") {
    const { ignored, done } = single[op];
    if (done(found, args)) return { unchanged: args.id };
    const { id: _id, ...target } = args;
    // The provider stores the favorite together with the folder.
    const both = op === "favorite" ? { folderId: found.folderId ?? null } : {};
    return {
      change: { op, id: args.id, base, ...both, ...target },
      entry: {
        id: args.id,
        base,
        after: rest(found, ignored),
        unique: false,
        ...both,
        ...target,
      },
    };
  }
  const { name, type, value, generate } = args;
  const result = await encrypt({ op, name, type, value, generate }, found);
  if (result.refused) return result;
  const { request: body, after, unique } = result;
  // The provider stores the new field, or the sealed item, as it was sent.
  const mark = digestOf(body.data ?? body.fields.at(-1));
  return {
    change: { op: "update", id: args.id, base, body },
    entry: { id: args.id, base, after, mark, unique },
  };
}

async function prepareRename({ op, args: { id, name } }, data, encrypt) {
  const found = folderOf(data, id);
  if (!found) return refuse("folder-not-found");
  const { folders } = data.encryptedMetadata;
  const result = await encrypt({ op, id, name, folders });
  if (result.refused) return result;
  if (result.unchanged) return { unchanged: id };
  const { request: body, mark } = result;
  const base = digestOf(found);
  const written = [{ field: "name", name: null }];
  return {
    change: { op, id, base, body },
    version: { id: crypto.randomUUID(), op, written, source: null },
    entry: { id, base, mark, unique: true },
  };
}

// An item of an organization can be in a personal folder as well. Items that
// this read cannot open are missing here. The provider module looks for them in
// the provider's own list right before it deletes.
async function prepareDelete({ op, args: { id } }, data, encrypt) {
  const found = folderOf(data, id);
  if (!found) return refuse("folder-not-found");
  if (data.ciphers.some(({ folderId }) => folderId?.toLowerCase() === id))
    return refuse("folder-not-empty");
  const { folders } = data.encryptedMetadata;
  const result = await encrypt({ op, id, folders });
  if (result.refused) return result;
  return {
    change: { op, id, base: foldersOf(folders) },
    entry: { id, base: digestOf(found), unique: false },
  };
}

async function prepare(request, data, encrypt, copies) {
  const { op, args } = request;
  if (["create-login", "create-note", "create-item"].includes(op)) {
    if (args.folderId && !folderOf(data, args.folderId)) return refuse("folder-not-found");
    const [values = {}] = Object.values(args.content ?? {});
    if (!Object.entries(values).every(([field, value]) => acceptable({ field, value })))
      return refuse("unsupported-value");
    const now = new Date().toISOString();
    const { request: body, mark, refused } = await encrypt({ op, ...args, now });
    if (refused) return refuse(refused);
    return {
      change: { op, body },
      entry: {
        id: null,
        base: idsOf(op, data),
        mark,
        unique: true,
        folderId: args.folderId,
      },
    };
  }
  if (op === "create-folder") {
    const { folders } = data.encryptedMetadata;
    const result = await encrypt({ op, name: args.name, folders });
    if (result.refused) return result;
    const { request: body, mark } = result;
    return {
      change: { op, body },
      entry: { id: null, base: idsOf(op, data), mark, unique: true },
    };
  }
  if (op === "rename-folder") return await prepareRename(request, data, encrypt);
  if (op === "delete-folder") return await prepareDelete(request, data, encrypt);
  return await prepareItem(request, data, encrypt, copies);
}

// These answers come before anything is sent.
const unsent = {
  refused: "not-sent",
  changed: "changed",
  incomplete: "unsupported-item",
  occupied: "folder-not-empty",
  unoffered: "type-not-offered",
};

function outcome(status, id, snapshot = null, reason = null) {
  return { status, reason, id, snapshot };
}

function drop(versions, userId, { op, id, operation }) {
  if (copied.includes(op)) versions.discard(userId, id, operation);
}

function revisionOf({ op, id }, data) {
  const list = op.endsWith("-folder") ? data.encryptedMetadata.folders : data.ciphers;
  return list.find((entry) => entry.id.toLowerCase() === id)?.revisionDate ?? null;
}

// Without the provider's acceptance only new ciphertext proves whose change it
// was. Any client can clear a value or archive an item in the same way. `sent`
// is the operation of this call. In a later call another client can already
// have advanced the revision.
function resultOf(entry, data, sent) {
  const { id: target, status, operation } = entry;
  const done = status === "done";
  return {
    target,
    status,
    own: done && (entry.answer === "accepted" || entry.unique),
    after: done && operation === sent ? revisionOf(entry, data) : null,
  };
}

// Read the account again and settle earlier changes with it.
async function look({ store, journal, receipts, versions, read, renew }, clock, sent = null) {
  // The provider's data can be older than the end of this read.
  const now = clock();
  let state = await read();
  const { data, userId, keyGeneration: id } = state;
  const prior = await journal.load(id);
  const entries = prior.map((entry) => settle(entry, data, now));
  const settled = entries.filter((entry, index) => entry !== prior[index]);
  if (settled.length > 0) {
    // Without a visible effect the account can be as it was. A retry needs
    // another snapshot, because the old one names this result.
    if (settled.some((entry) => entry.status !== "done")) state = await renew(state);
    const rows = await Promise.all(
      settled.map((entry) => receipts.settle(entry.operation, resultOf(entry, data, sent))),
    );
    await journal.save(store, id, entries, now, () => {
      for (const row of rows) if (row) receipts.update(row);
      // The copy for a change that certainly never happened would mislead a
      // reader. After a conflict it can be the only old state, so it stays.
      for (const entry of settled)
        if (entry.status === "not-applied") drop(versions, userId, entry);
    });
  }
  return { state, entries, snapshot: await snapshotOf(state) };
}

async function attempt(deps, request, intent, progress, clock) {
  const { store, journal, receipts, versions, submit, prepareChange, schedule } = deps;
  const { op, args, snapshot: expected } = request;
  const target = args.id ?? null;
  const { state, entries, snapshot } = await look(deps, clock);
  const { data, enrollment, userId, keyGeneration: id } = state;

  // The same arguments always mean the same change. Report its result, and
  // never send it a second time.
  const repeated = entries.find((entry) => entry.intent === intent && entry.expected === expected);
  if (repeated) return outcome(repeated.status, repeated.id);
  const open = entries.filter((entry) => entry.status === "unknown");
  const same = open.find((entry) => entry.intent === intent);
  if (same) return outcome("unknown", same.id);
  // An open one can still take the name.
  const waits = ({ id: other, op: earlier }) =>
    (target && other === target) || (naming.includes(op) && naming.includes(earlier));
  if (open.some(waits)) return outcome("refused", target, null, "change-pending");
  // Do not return the current snapshot. The client has to read what it names.
  if (snapshot !== expected) return outcome("refused", target, null, "stale-snapshot");

  const encrypt = (change, found) => encryptChange(prepareChange, data, enrollment, change, found);
  const copies = {
    // Null for a version that is missing, expired or unreadable.
    async open(itemId, versionId) {
      try {
        return (await versions.read(userId, itemId, versionId)).item;
      } catch (error) {
        log("kept version not read", { error });
        return null;
      }
    },
  };
  const plan = await prepare(request, data, encrypt, copies);
  if (plan.refused) return outcome("refused", target, snapshot, plan.refused);
  if (plan.unchanged) return outcome("unchanged", target, snapshot);
  // An open request can still delete the folder or put an item into it.
  const meets = ({ id: other, op: earlier, folderId }) =>
    (earlier === "delete-folder" && other === plan.entry.folderId) ||
    (op === "delete-folder" && folderId === target);
  if (open.some(meets)) return outcome("refused", target, null, "change-pending");

  const sentAt = clock();
  // One ID names the change, its record and the version that it keeps.
  const operation = plan.version?.id ?? crypto.randomUUID();
  const entry = {
    ...plan.entry,
    operation,
    intent,
    expected,
    op,
    sentAt,
    answer: "unknown",
    status: "unknown",
  };
  const receipt = await receipts.seal({
    id: operation,
    user: userId,
    sent: sentAt,
    value: {
      operation: op,
      target: entry.id,
      status: "unknown",
      own: false,
      before: entry.id && revisionOf(entry, data),
      after: null,
    },
  });
  await journal.save(store, id, [entry, ...entries], sentAt, () => receipts.insert(receipt));
  // Also wakes the object for this change, should it end here.
  progress.recorded = true;
  await schedule();
  let answer = "unknown";
  progress.sent = true;
  // Nothing is sent if the old item cannot be stored.
  const keep = plan.version
    ? async (owner, item) => {
        await versions.save({ ...plan.version, userId: owner, itemId: target, item });
        await schedule();
      }
    : undefined;
  try {
    answer = await submit(state, plan.change, keep);
  } catch (error) {
    // The request may have left. Only a fresh read can tell.
    log("answer of the change lost", { operation: op, error });
  }
  if (Object.hasOwn(unsent, answer)) {
    progress.sent = false;
    drop(versions, userId, entry);
    await journal.save(store, id, entries, clock(), () => receipts.remove(operation));
    return outcome("refused", target, null, unsent[answer]);
  }
  if (answer !== "accepted" && answer !== "rejected") answer = "unknown";
  await journal.save(store, id, [{ ...entry, answer }, ...entries], clock());
  const after = await look(deps, clock, operation);
  const settled = after.entries.find(
    (item) => item.intent === intent && item.expected === expected,
  );
  const { status, id: changed } = settled;
  // The new snapshot names the whole account. Return it only if nothing else
  // changed, because the client has not seen anything else.
  const seen = status === "done" && others(data, changed) === others(after.state.data, changed);
  return outcome(status, changed, seen ? after.snapshot : null);
}

/**
 * Settles earlier changes without making one. It never refreshes the session. A lost
 * answer to that would end the connection, although nobody has asked for anything.
 */
export async function settleChanges({ account, ...deps }, clock = Date.now) {
  await account.change(({ read, ...access }) =>
    look({ ...deps, ...access, read: () => read({ refresh: false }) }, clock),
  );
}

/** Makes one change. `account` lets nothing else happen meanwhile. */
export async function changeAccount({ account, ...deps }, input, clock = Date.now) {
  const { store, journal } = deps;
  const parsed = v.safeParse(changeRequest, input);
  if (!parsed.success) return outcome("refused", null, null, "invalid-request");
  const request = parsed.output;
  const { op, args, snapshot } = request;
  const intent = await intentOf(request);
  const progress = { recorded: false, sent: false };
  try {
    return await account.change((access) =>
      attempt({ ...deps, ...access }, request, intent, progress, clock),
    );
  } catch (error) {
    log("change stopped", { operation: op, sent: progress.sent, error });
    if (progress.sent) return outcome("unknown", args.id ?? null);
    // An earlier call with these arguments may have sent the change. Then the
    // journal still has it. Without an entry nothing has left.
    const entries = await journal.load(store.status().id);
    const entry = entries.find((item) => item.intent === intent && item.expected === snapshot);
    if (entry) return outcome("unknown", entry.id);
    return outcome("refused", args.id ?? null, null, "unavailable");
  } finally {
    // The result is known by now, whatever happens here.
    if (progress.recorded) await deps.follow();
  }
}

/** What the journal knows a change by. A release must not change it, or it sends a repeated call again. */
export async function intentOf({ op, args }) {
  const values = Object.entries(args).map(([name, value]) => [name, ordered(value)]);
  return await fingerprint(JSON.stringify([op, ...values]));
}

function ordered(value) {
  if (Array.isArray(value)) return value.map(ordered);
  if (value === null || typeof value !== "object") return value;
  return Object.entries(value)
    .sort(([left], [right]) => (left < right ? -1 : 1))
    .map(([name, entry]) => [name, ordered(entry)]);
}
