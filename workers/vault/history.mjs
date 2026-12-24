// Earlier states of one personal item or folder, from the copies in Sync. A
// written value is shown only if the ordinary item read shows the same field
// both in the copy and in the item as it is now. Everything else is named
// only. That a value was written never says whether it differed.
import { openCopies, openNames } from "../provider.mjs";
import { connectionId, generation } from "../ticket.mjs";
import { slots } from "../values.mjs";
import { check, exact, stampOf } from "../wire.mjs";
import { freshAccount } from "./account.mjs";
import { snapshotOf } from "./management.mjs";

const uuid = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/u;
const secret = new Set(["password", "totp", "number", "code"]);
const operations = {
  "set-values": "set",
  "edit-uris": "set",
  "restore-values": "restore",
  "restore-uris": "restore",
  "rename-folder": "set",
};
const encoder = new TextEncoder();
const groups = { 1: "login", 3: "card", 4: "identity" };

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
    return found?.type === "linked" ? undefined : found;
  }
  if (field === "uris") return { value: view.uris };
  if (secret.has(field) || !slots[view.type].includes(field)) return undefined;
  if (["name", "notes"].includes(field) || view.type === 1) return { value: view[field] };
  return { value: view[groups[view.type]][field] };
}

function describe(target, view, current) {
  const old = view && shown(view, target);
  const now = shown(current, target);
  const visible = old && now && old.type === now.type;
  return { ...target, withheld: !visible, oldValue: visible ? old.value : null };
}

// End a page early rather than exceed the response limit of the MCP Worker.
// Old values that are too large on their own stay out, but can be restored.
const pageLimit = 200 * 1024;
function fit(versions) {
  const page = [];
  let size = 0;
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
    if (size > pageLimit && page.length > 0) break;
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
  const [current, ...views] = await open(openCopies, found, copies);
  check(current);
  return (index) => ({
    readable: views[index] !== null,
    written: copies[index].written.map((target) => describe(target, views[index], current)),
  });
}

export async function readHistory({ store, notes, source, openSnapshot }, input) {
  const request = structuredClone(input);
  validate(request);
  const { control } = await freshAccount(store, source, openSnapshot);
  const record = control.current(connectionId);
  const stamp = stampOf(record);
  const snapshot = await snapshotOf(stamp);
  check(request.snapshot === null || request.snapshot === snapshot);
  const data = JSON.parse(record.ciphertext);
  const named = (entry) => entry.id.toLowerCase() === request.id;
  const folder = data.encryptedMetadata.folders.find(named);
  const found = folder ?? data.ciphers.find(named);
  check(found && !found.organizationId);
  const { userId } = record.enrollment.metadata;
  const page = await source.versions(record.keyGeneration, request.id, request.before);
  check(page && page.versions.length <= 10 && typeof page.more === "boolean");
  const copies = [];
  for (const version of page.versions) copies.push(await notes.open(version, userId, request.id));
  const open = (opener, first, rest) =>
    opener(openSnapshot, data, record.enrollment, [first, ...rest.map(({ item }) => item)]);
  const contents = await (folder ? describeFolder : describeItem)(copies, found, open);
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
