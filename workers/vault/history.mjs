// Earlier states of one personal item or folder, from the copies in Sync. A
// written value is shown only if the ordinary item read shows the same field
// both in the copy and in the item as it is now. Everything else is named,
// with the length and kinds of characters that the copy's item read gives.
// That a value was written never says whether it differed.
import { openCopies, openNames } from "../provider.mjs";
import { connectionId, generation } from "../ticket.mjs";
import { secretNames, slots } from "../values.mjs";
import { shownField } from "../visible.mjs";
import { check, exact, stampOf } from "../wire.mjs";
import { freshAccount } from "./account.mjs";
import { log } from "../log.mjs";
import { manage, snapshotOf } from "./management.mjs";

const uuid = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/u;
const operations = {
  "set-values": "set",
  "edit-uris": "set",
  "restore-values": "restore",
  "restore-uris": "restore",
  "rename-folder": "set",
};
const encoder = new TextEncoder();
const groups = {
  1: "login",
  3: "card",
  4: "identity",
  5: "sshKey",
  6: "bankAccount",
  7: "driversLicense",
  8: "passport",
};

function validate(request) {
  exact(request, ["op", "snapshot", "id", "before"]);
  const { op, snapshot, id, before } = request;
  check(op === "history" && typeof id === "string" && uuid.test(id));
  check(snapshot === null || (typeof snapshot === "string" && /^[0-9a-f]{64}$/u.test(snapshot)));
  if (before !== null) generation(before);
}

// The value in the public view, or undefined if the view does not have it.
function shown(view, { field, name }) {
  if (field === "custom") {
    // The written field may be a hidden one with the same name.
    if (view.repeated.includes(name)) return undefined;
    const found = view.fields.find((entry) => entry.name === name);
    return found?.type === "linked" || found?.value === undefined ? undefined : found;
  }
  if (field === "uris") return { value: view.uris.flatMap(({ uri }) => uri ?? []) };
  if (secretNames.includes(field) || !slots[view.type].includes(field)) return undefined;
  if (["name", "notes"].includes(field) || view.type === 1) return { value: view[field] };
  return { value: view[groups[view.type]][field] };
}

// What the public view tells about a value that it does not show. Undefined if
// it does not say which value it was, or if the value was readable then.
function concealed(view, { field, name }) {
  if (field !== "custom") return view.hidden[field];
  if (view.repeated.includes(name)) return undefined;
  return view.fields.find((entry) => entry.name === name)?.hidden;
}

function describe(target, view, current) {
  const old = view && shown(view, target);
  const now = shown(current, target);
  if (old && now && old.type === now.type)
    return { ...target, withheld: false, oldValue: old.value };
  const hidden = view ? concealed(view, target) : undefined;
  const entry = { ...target, withheld: true, oldValue: null };
  return hidden === undefined ? entry : { ...entry, hidden };
}

// End a page early rather than exceed the response limit of the MCP Worker.
// Old values that are too large on their own stay out, but can be restored.
const pageLimit = 200 * 1024;
function fit(versions, used = 0) {
  const page = [];
  let size = used;
  for (const version of versions) {
    let next = version;
    let length = encoder.encode(JSON.stringify(next)).length;
    if (length > pageLimit) {
      const written = version.written.map((entry) => ({
        ...entry,
        withheld: true,
        oldValue: null,
      }));
      next = { ...version, written };
      ({ length } = encoder.encode(JSON.stringify(next)));
    }
    size += length;
    if (size > pageLimit && (page.length > 0 || used > 0)) break;
    page.push(next);
  }
  return page;
}

// A folder has only a name, which every folder list shows.
async function describeFolder(copies, found, open) {
  const [current, ...names] = await open(openNames, found, copies);
  check(current !== null);
  return (index) => {
    const oldValue = names[index];
    const withheld = oldValue === null;
    return { readable: !withheld, written: [{ field: "name", name: null, withheld, oldValue }] };
  };
}

async function describeItem(copies, found, open) {
  const opened = await open(openCopies, found, copies);
  const [current, ...views] = opened.map(
    (view) => view && { ...view, fields: view.fields.map(shownField) },
  );
  check(current);
  return (index) => ({
    readable: views[index] !== null,
    written: copies[index].written.map((target) => describe(target, views[index], current)),
  });
}

async function listVersions({ notes, source, openSnapshot }, control, request) {
  const record = control.current(connectionId);
  const stamp = stampOf(record);
  const snapshot = await snapshotOf(stamp);
  check(request.snapshot === null || request.snapshot === snapshot, "stale snapshot");
  const data = JSON.parse(record.ciphertext);
  const named = (entry) => entry.id.toLowerCase() === request.id;
  const folder = data.encryptedMetadata.folders.find(named);
  const found = folder ?? data.ciphers.find(named);
  check(found);
  // Recludat changes only personal items, so it keeps nothing of the others.
  if (found.organizationId) return { snapshot, versions: [], more: false };
  const { userId } = record.enrollment.metadata;
  const page = await source.versions(record.keyGeneration, request.id, request.before);
  check(page && page.versions.length <= 10 && typeof page.more === "boolean");
  const copies = [];
  for (const version of page.versions) copies.push(await notes.open(version, userId, request.id));
  const open = (opener, first, rest) =>
    opener(openSnapshot, data, record.enrollment, [first, ...rest.map(({ item }) => item)]);
  const describeAll = folder ? describeFolder : describeItem;
  const contents = copies.length > 0 ? await describeAll(copies, found, open) : undefined;
  const versions = copies.map(({ id, savedAt, op, source: from }, index) => ({
    id,
    savedAt,
    operation: operations[op],
    restoredFrom: from,
    ...contents(index),
  }));
  check((await control.confirm(connectionId, stamp, record.digest)) === true);
  const fitting = fit(versions);
  return { snapshot, versions: fitting, more: page.more || fitting.length < versions.length };
}

export async function readHistory(deps, input) {
  const request = structuredClone(input);
  validate(request);
  const { control } = await freshAccount(deps.store, deps.source, deps.openSnapshot);
  return await listVersions(deps, control, request);
}

// One item with its newest versions, from a single fetch of the account. The
// item always comes whole. Versions that no longer fit into the response stay
// out, and `more` says so. If the versions cannot be read, the item still can.
export async function readItem(deps, input) {
  const { id, snapshot } = input;
  const { control } = await freshAccount(deps.store, deps.source, deps.openSnapshot);
  const request = { id, snapshot, before: null };
  const kept = await listVersions(deps, control, request).catch((error) => {
    log("history left out", { error });
    return null;
  });
  // Last, so that a current code has not expired meanwhile.
  const reply = await manage(control, deps.openSnapshot, connectionId, input);
  if (!kept) return { ...reply, history: null };
  const versions = fit(kept.versions, encoder.encode(JSON.stringify(reply)).length);
  const more = kept.more || versions.length < kept.versions.length;
  return { ...reply, history: { versions, more } };
}
