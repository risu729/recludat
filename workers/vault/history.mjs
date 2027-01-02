// Earlier states of one personal item or folder, from the kept copies. A
// written value is shown only if the ordinary item read shows the same field
// both in the copy and in the item as it is now. Everything else is named,
// with the length and kinds of characters that the copy's item read gives.
// That a value was written never says whether it differed.
import { openProvider } from "../provider.mjs";
import { generation } from "../ticket.mjs";
import { secretNames, slots } from "../values.mjs";
import { check, exact } from "../wire.mjs";
import { log } from "../log.mjs";
import { readWith, snapshotOf } from "./management.mjs";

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

// What an answer says about each version. `views` has the opened copies, in which
// null stands for one that cannot be opened.
function describeAll(versions, views, current, folder) {
  check(current && views.length === versions.length);
  return versions.map(({ id, savedAt, op, source: restoredFrom, written }, index) => {
    const view = views[index];
    const readable = view !== null;
    return {
      id,
      savedAt,
      operation: operations[op],
      restoredFrom,
      readable,
      // A folder has only a name, which every folder list shows.
      written: folder
        ? [{ field: "name", name: null, withheld: !readable, oldValue: view?.name ?? null }]
        : written.map((target) => describe(target, view, current)),
    };
  });
}

// The kept versions of an item or a folder, each still with its encrypted copy.
async function keptVersions({ state, versions }, { id, before }) {
  const { data, userId } = state;
  const named = (entry) => entry.id.toLowerCase() === id;
  const folder = data.encryptedMetadata.folders.some(named);
  const found = folder || data.ciphers.find(named);
  check(found);
  // Recludat changes only personal items, so it keeps nothing of the others.
  if (found.organizationId) return { folder, versions: [], more: false };
  return { folder, ...(await versions.list(userId, id, before)) };
}

/** `deps` is what `manage` takes, and the kept versions. */
export async function readHistory(deps, input) {
  const request = structuredClone(input);
  validate(request);
  const { state, confirm, openSnapshot } = deps;
  const snapshot = await snapshotOf(state);
  check(request.snapshot === null || request.snapshot === snapshot, "stale snapshot");
  const { folder, versions: kept, more } = await keptVersions(deps, request);
  let versions = [];
  if (kept.length > 0) {
    const copies = kept.map(({ item }) => item);
    const provider = await openProvider(openSnapshot, state.data, state.enrollment, {
      ...(folder ? { op: "folder" } : { op: "item", totp: false, nowMs: 0 }),
      item: request.id,
      copies,
    });
    provider.close();
    versions = describeAll(kept, provider.copies, provider.items[0], folder);
  }
  confirm(state);
  const fitting = fit(versions);
  return { snapshot, versions: fitting, more: more || fitting.length < versions.length };
}

function leftOut(error) {
  log("history left out", { error });
  return null;
}

// One item with its newest versions, from a single fetch of the account and
// opened at once. The item always comes whole. Versions that no longer fit into
// the response stay out, and `more` says so. If the versions cannot be read, the
// item still can.
export async function readItem(deps, input) {
  // First, so that a current code does not expire meanwhile.
  const kept = await keptVersions(deps, { id: input.id, before: null }).catch(leftOut);
  const copies = (kept?.versions ?? []).map(({ item }) => item);
  const { reply, current, views } = await readWith(deps, input, copies);
  if (!kept) return { ...reply, history: null };
  try {
    const all = describeAll(kept.versions, views, current, false);
    const versions = fit(all, encoder.encode(JSON.stringify(reply)).length);
    return { ...reply, history: { versions, more: kept.more || versions.length < all.length } };
  } catch (error) {
    return { ...reply, history: leftOut(error) };
  }
}
