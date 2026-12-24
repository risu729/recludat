// Earlier states of one personal item, from the copies that Sync keeps. A
// written value is shown only if the ordinary item read shows the same field
// both in the copy and in the item as it is now. Everything else is named
// only. That a value was written never says whether it differed.
import { openCopies } from "../provider.mjs";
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
};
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
    const found = view.fields.filter((entry) => entry.name === name);
    return found.length === 1 && found[0].type !== "linked" ? found[0] : undefined;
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

export async function readHistory({ store, notes, source, openSnapshot }, input) {
  const request = structuredClone(input);
  validate(request);
  const { control } = await freshAccount(store, source, openSnapshot);
  const record = control.current(connectionId);
  const stamp = stampOf(record);
  const snapshot = await snapshotOf(stamp);
  check(request.snapshot === null || request.snapshot === snapshot);
  const data = JSON.parse(record.ciphertext);
  const found = data.ciphers.find((entry) => entry.id.toLowerCase() === request.id);
  check(found && !found.organizationId);
  const { userId } = record.enrollment.metadata;
  const page = await source.versions(record.keyGeneration, request.id, request.before);
  check(page && page.versions.length <= 10 && typeof page.more === "boolean");
  const copies = [];
  for (const version of page.versions) copies.push(await notes.open(version, userId, request.id));
  const [current, ...views] = await openCopies(openSnapshot, data, record.enrollment, [
    found,
    ...copies.map(({ item }) => item),
  ]);
  check(current);
  const versions = copies.map(({ id, savedAt, op, source: from, written }, index) => ({
    id,
    savedAt,
    operation: operations[op],
    restoredFrom: from,
    readable: views[index] !== null,
    written: written.map((target) => describe(target, views[index], current)),
  }));
  check((await control.confirm(connectionId, stamp, record.digest)) === true);
  return { snapshot, versions, more: page.more };
}
