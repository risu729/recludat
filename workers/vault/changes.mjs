// One typed change of the personal vault for the MCP Worker. Each call names
// the snapshot of the client's last read, encrypts here, is sent once by Sync
// and is judged by a fresh read. Errors never say more than a fixed reason.
import { contentOf, digestOf, foldersOf, patch, sshKeyOf, updateOf } from "../cipher.mjs";
import { encryptChange } from "../provider.mjs";
import { log } from "../log.mjs";
import { connectionId, generation } from "../ticket.mjs";
import { accountTypes, contents, slotNames } from "../values.mjs";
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

function isPolicy(value, min = 8) {
  exact(value, ["length", "uppercase", "lowercase", "digits", "symbols"]);
  const { length, ...classes } = value;
  const chosen = Object.values(classes);
  return (
    Number.isInteger(length) &&
    length >= min &&
    length <= 128 &&
    chosen.every((used) => typeof used === "boolean") &&
    chosen.includes(true)
  );
}

function isTarget({ field, name }) {
  if (!slotNames.includes(field)) return false;
  return field === "custom" ? isText(name, 200, 1) : name === null;
}

// Each target at most once, so that the order of a list has no meaning.
function areTargets(list) {
  const seen = new Set(list.map(({ field, name }) => JSON.stringify([field, name])));
  return list.length > 0 && list.length <= 20 && seen.size === list.length && list.every(isTarget);
}

function isNamed(entry) {
  exact(entry, ["field", "name"]);
  return isTarget(entry);
}

function isVersion(value) {
  generation(value);
  return true;
}

// A hidden custom field can also hold a short PIN.
const isGenerated = (field, policy) =>
  field === "password" ? isPolicy(policy) : field === "custom" && isPolicy(policy, 4);

function isAssignment(entry) {
  exact(entry, ["field", "name", "value", "generate"]);
  // The WASM module sees whether a custom field is hidden, and refuses otherwise.
  if (entry.generate !== null)
    return entry.value === null && isGenerated(entry.field, entry.generate);
  return entry.value === null || isText(entry.value, 5000, 1);
}

function areUris(value) {
  return Array.isArray(value) && value.length <= 20 && value.every((uri) => isText(uri, 2000, 1));
}

// One kind with its properties, such as { card: { number } }. An SSH key
// without any is a new one to generate.
function isContent(value) {
  const [[kind, values], ...more] = Object.entries(value);
  const names = Object.keys(values);
  return (
    more.length === 0 &&
    Object.hasOwn(contents, kind) &&
    typeof values === "object" &&
    !Array.isArray(values) &&
    (names.length > 0 || kind === "sshKey") &&
    names.every((name) => contents[kind].includes(name) && isText(values[name], 5000, 1))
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
    password: isPolicy,
  },
  "create-note": {
    name: (value) => isText(value, 200, 1),
    notes: (value) => isText(value, 5000, 1),
    folderId: (value) => value === null || isId(value),
  },
  "create-item": {
    name: (value) => isText(value, 200, 1),
    notes: (value) => value === null || isText(value, 5000, 1),
    folderId: (value) => value === null || isId(value),
    content: isContent,
  },
  "create-folder": { name: (value) => isText(value, 200, 1) },
  "rename-folder": { ...item, name: (value) => isText(value, 200, 1) },
  "delete-folder": item,
  "add-field": {
    ...item,
    name: (value) => isText(value, 200, 1),
    type: (value) => ["text", "boolean", "hidden"].includes(value),
    value: (value) => value === null || isText(value, 2000),
    generate: (value) => value === null || isGenerated("custom", value),
  },
  move: { ...item, folderId: (value) => value === null || isId(value) },
  favorite: { ...item, favorite: (value) => typeof value === "boolean" },
  archive: item,
  unarchive: item,
  trash: item,
  restore: item,
  "set-values": {
    ...item,
    values: (value) => Array.isArray(value) && value.every(isAssignment) && areTargets(value),
    overwrite: (value) => typeof value === "boolean",
  },
  "edit-uris": {
    ...item,
    add: (value) => areUris(value) && value.every(isWebUri),
    remove: areUris,
  },
  "restore-values": {
    ...item,
    version: isVersion,
    targets: (value) => Array.isArray(value) && value.every(isNamed) && areTargets(value),
  },
  "restore-uris": { ...item, version: isVersion },
};

// These keep a copy of the whole item in Sync before they replace anything.
const kept = ["set-values", "edit-uris", "restore-values", "restore-uris"];
// So does this one with the folder.
const copied = [...kept, "rename-folder"];
// Each of these needs a name that no other folder has.
const naming = ["create-folder", "rename-folder"];

// The hosted provider's limits for encrypted text. It would reject a longer
// value after the request was sent.
const limits = {
  ...Object.fromEntries(slotNames.map((name) => [name, 1000])),
  notes: 10_000,
  uri: 10_000,
  password: 5000,
  value: 5000,
  privateKey: 12_000,
  publicKey: 6000,
};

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
  if (op === "add-field") {
    check((args.value === null) !== (args.generate === null));
    check(args.generate === null || args.type === "hidden");
  }
}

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
  return digestOf(contentOf(found, ["revisionDate", ...ignored]));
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

async function trace(entry, data) {
  if (entry.op === "delete-folder")
    return folderOf(data, entry.id) ? null : { id: entry.id, same: true };
  if (entry.op === "create-folder") {
    for (const { id, name } of data.encryptedMetadata.folders)
      if ((await digestOf(name)) === entry.mark) return { id: id.toLowerCase(), same: true };
    return null;
  }
  if (entry.op === "rename-folder") {
    const found = folderOf(data, entry.id);
    if (!found || (await digestOf(found.name)) !== entry.mark) return null;
    return { id: entry.id, same: true };
  }
  if (entry.op.startsWith("create-")) {
    for (const found of data.ciphers)
      if ((await markOf(found)) === entry.mark) return { id: found.id.toLowerCase(), same: true };
    return null;
  }
  const found = byId(data, entry.id);
  if (!found) return null;
  // The new ciphertext is unique. A partial match cannot tell what arrived.
  if (kept.includes(entry.op))
    return (await rest(found, [])) === entry.after ? { id: entry.id, same: true } : null;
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
  const found = entry.op.endsWith("-folder") ? folderOf(data, entry.id) : byId(data, entry.id);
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
  const next = result.parts ? patch(found, result.parts) : { data: result.sealed };
  if (tooLong(next)) return refuse("too-long");
  const versionId = crypto.randomUUID();
  const source = args.version ?? null;
  const note = await copies.seal({ versionId, itemId: args.id, op, base, written, source });
  return {
    change: {
      op: "update",
      id: args.id,
      base,
      body: { ...updateOf(found, next), encryptedByKeyId: result.encryptedByKeyId },
    },
    version: { id: versionId, note },
    entry: {
      id: args.id,
      base,
      after: await rest({ ...found, ...next }, []),
      // A sealed item is encrypted anew as a whole.
      unique: Boolean(result.sealed) || isUnique(next, found),
    },
  };
}

async function prepareItem({ op, args }, data, encrypt, copies) {
  const found = byId(data, args.id);
  const problem = admitItem(op, found);
  if (problem) return problem;
  if (args.folderId && !folderOf(data, args.folderId)) return refuse("folder-not-found");
  const base = await digestOf(contentOf(found));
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
        after: await rest(found, ignored),
        unique: false,
        ...both,
        ...target,
      },
    };
  }
  const { name, type, value, generate } = args;
  const result = await encrypt({ op, name, type, value, generate }, found);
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
      unique: true,
    },
  };
}

async function prepareRename({ op, args: { id, name } }, data, encrypt, copies) {
  const found = folderOf(data, id);
  if (!found) return refuse("folder-not-found");
  const { folders } = data.encryptedMetadata;
  const result = await encrypt({ op, id, name, folders });
  if (result.refused) return result;
  if (result.unchanged) return { unchanged: id };
  const { request: body } = result;
  if (tooLong(body)) return refuse("too-long");
  const base = await digestOf(found);
  const versionId = crypto.randomUUID();
  const written = [{ field: "name", name: null }];
  const note = await copies.seal({ versionId, itemId: id, op, base, written });
  return {
    change: { op, id, base, body },
    version: { id: versionId, note },
    entry: { id, base, mark: await digestOf(body.name), unique: true },
  };
}

// An item of an organization can be in a personal folder as well. Items that
// this read cannot open are missing here. Sync looks for them in the provider's
// own list right before it deletes.
async function prepareDelete({ op, args: { id } }, data, encrypt) {
  const found = folderOf(data, id);
  if (!found) return refuse("folder-not-found");
  if (data.ciphers.some(({ folderId }) => folderId?.toLowerCase() === id))
    return refuse("folder-not-empty");
  const { folders } = data.encryptedMetadata;
  const result = await encrypt({ op, id, folders });
  if (result.refused) return result;
  return {
    change: { op, id, base: await foldersOf(folders) },
    entry: { id, base: await digestOf(found), unique: false },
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
    const { request: body, refused } = await encrypt({ op, ...args, now });
    if (refused) return refuse(refused);
    if (body.sshKey) body.sshKey = sshKeyOf(body.sshKey);
    if (tooLong(body)) return refuse("too-long");
    return {
      change: { op, body },
      entry: {
        id: null,
        base: await idsOf(op, data),
        mark: await markOf(body),
        unique: true,
        folderId: args.folderId,
      },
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
      entry: {
        id: null,
        base: await idsOf(op, data),
        mark: await digestOf(body.name),
        unique: true,
      },
    };
  }
  if (op === "rename-folder") return await prepareRename(request, data, encrypt, copies);
  if (op === "delete-folder") return await prepareDelete(request, data, encrypt);
  return await prepareItem(request, data, encrypt, copies);
}

// Sync answers "refused" and these reasons before it sends anything.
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

async function drop(source, id, { op, id: itemId, operation }) {
  if (!copied.includes(op)) return;
  try {
    await source.discard(id, itemId, operation);
  } catch (error) {
    // The copy stays until it expires.
    log("kept version not discarded", { error });
  }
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

// Whether the content has ciphertext that the item did not have before.
function isUnique(next, found) {
  const known = JSON.stringify(found);
  const isNew = (value) =>
    typeof value === "string"
      ? /^\d+\./u.test(value) && !known.includes(value)
      : value !== null && typeof value === "object" && Object.values(value).some(isNew);
  return isNew(next);
}

// Read the account again and settle earlier changes with it.
async function look({ store, journal, receipts, source, openSnapshot }, clock, sent = null) {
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
  // The copy for a change that certainly never happened would mislead a reader.
  // After a conflict it can be the only old state, so it stays.
  const settled = entries.filter((entry, index) => entry !== prior[index]);
  for (const entry of settled) if (entry.status === "not-applied") await drop(source, id, entry);
  if (settled.length > 0) {
    // Without a visible effect the account can be as it was. A retry needs
    // another snapshot, because the old one names this result.
    if (settled.some((entry) => entry.status !== "done")) stamp = await renewSnapshot(store, id);
    const rows = await Promise.all(
      settled.map((entry) => receipts.settle(entry.operation, resultOf(entry, data, sent))),
    );
    await journal.save(store, id, entries, now, () => {
      for (const row of rows) if (row) receipts.update(row);
    });
  }
  return { record, sourceId, data, entries, id, snapshot: await snapshotOf(stamp) };
}

async function attempt(deps, request, intent, progress, clock) {
  const { store, journal, notes, receipts, source, prepareChange, scheduleExpiry } = deps;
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
  // An open one can still take the name.
  const waits = ({ id: other, op: earlier }) =>
    (target && other === target) || (naming.includes(op) && naming.includes(earlier));
  if (open.some(waits)) return outcome("refused", target, null, "change-pending");
  // Do not return the current snapshot. The client has to read what it names.
  if (snapshot !== expected) return outcome("refused", target, null, "stale-snapshot");

  const encrypt = (change, found) =>
    encryptChange(prepareChange, data, record.enrollment, change, found);
  const { userId } = record.enrollment.metadata;
  const copies = {
    seal: (note) => notes.seal({ ...note, userId }),
    async open(itemId, versionId) {
      const version = await source.version(id, itemId, versionId);
      return version && (await notes.open(version, userId, itemId)).item;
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
  await scheduleExpiry();
  let answer = "unknown";
  progress.sent = true;
  try {
    answer = plan.version
      ? await source.replace(id, record.digest, before.sourceId, plan.change, plan.version)
      : await source.submit(id, record.digest, before.sourceId, plan.change);
  } catch (error) {
    // The request may have left. Only a fresh read can tell.
    log("answer of the change lost", { operation: op, error });
  }
  if (Object.hasOwn(unsent, answer)) {
    await drop(source, id, entry);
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
  } catch (error) {
    log("change stopped", { operation: op, sent: progress.sent, error });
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
  if (Array.isArray(value)) return value.map(ordered);
  if (value === null || typeof value !== "object") return value;
  return Object.entries(value)
    .sort(([left], [right]) => (left < right ? -1 : 1))
    .map(([name, entry]) => [name, ordered(entry)]);
}
