// Compare and reuse encrypted items without opening them. Both private Workers
// import this module. It holds no key and never reads a decrypted value.
import { check, fingerprint } from "./wire.mjs";

const iso = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/u;

function empty(value) {
  return value === null || value === undefined || (Array.isArray(value) && value.length === 0);
}

// Servers format the same stored date differently and omit or repeat empty
// values. Ignore those differences alone. The order of every list counts.
function canonical(value) {
  if (typeof value === "string")
    return iso.test(value) ? "date:" + Temporal.Instant.from(value).epochMilliseconds : value;
  if (Array.isArray(value)) return value.map(canonical);
  if (value === null || typeof value !== "object") return value;
  return Object.fromEntries(
    Object.entries(value)
      .filter(([, entry]) => !empty(entry))
      .sort(([left], [right]) => (left < right ? -1 : 1))
      .map(([name, entry]) => [name, canonical(entry)]),
  );
}

export function digestOf(value) {
  return fingerprint(JSON.stringify(canonical(value)));
}

// The provider can list the folders in any order.
export function foldersOf(folders) {
  return digestOf(folders.toSorted((left, right) => (left.id < right.id ? -1 : 1)));
}

// The provider computes these values for each reader. They are not content
// of the item, and a request cannot set them.
const derived = ["collectionIds", "edit", "organizationUseTotp", "permissions", "viewPassword"];

function without(item, names) {
  return Object.fromEntries(Object.entries(item).filter(([name]) => !names.includes(name)));
}

export function contentOf(item, ignored = []) {
  const content = without(item, [...derived, ...ignored]);
  // Some servers sign a new download link on every read.
  if (content.attachments)
    content.attachments = content.attachments.map((entry) => without(entry, ["url"]));
  return content;
}

function lowerFirst(name) {
  if (name === "SSHKey") return "sshKey";
  if (name === "SSN") return "ssn";
  return name[0].toLowerCase() + name.slice(1);
}

function covers(admitted, raw) {
  if (empty(raw)) return true;
  if (Array.isArray(raw))
    return (
      Array.isArray(admitted) &&
      raw.length === admitted.length &&
      raw.every((entry, index) => covers(admitted[index], entry))
    );
  if (typeof raw !== "object") return admitted !== null && typeof admitted !== "object";
  return (
    admitted !== null &&
    typeof admitted === "object" &&
    Object.entries(raw).every(([key, value]) => {
      const name = lowerFirst(key);
      return empty(value) || (Object.hasOwn(admitted, name) && covers(admitted[name], value));
    })
  );
}

// The content of each item type has a name of its own.
const kinds = [
  "login",
  "secureNote",
  "card",
  "identity",
  "sshKey",
  "bankAccount",
  "driversLicense",
  "passport",
];

// The provider's name for an SSH key's fingerprint differs from the SDK's.
export function sshKeyOf({ fingerprint: keyFingerprint = null, ...rest }) {
  return { ...rest, keyFingerprint };
}

// A full replacement drops every property that this code does not know.
// Report whether the admitted copy carries all that the provider returned.
export function complete(raw, admitted) {
  const ignored = new Set(["object", "data", ...derived]);
  const top = Object.fromEntries(
    Object.entries(raw).filter(([key]) => !ignored.has(lowerFirst(key))),
  );
  const kind = kinds[admitted.type - 1];
  const own = admitted[kind];
  let content = own;
  // Legacy responses repeat the first URI outside the list.
  if (own && kind === "login") content = { ...own, uri: own.uris?.[0]?.uri };
  if (own && kind === "sshKey") content = sshKeyOf(own);
  const known = {
    ...admitted,
    [kind]: content,
    attachments: admitted.attachments?.map((entry) => ({ ...entry, object: "attachment" })),
  };
  if (!covers(known, top)) return false;
  const data = raw.data ?? raw.Data;
  if (empty(data) || admitted.data) return true;
  return covers({ ...known, ...known[kind] }, JSON.parse(data));
}

// The number of replaced passwords and hidden values that the official clients
// keep in an item. The provider stores whatever a client sends.
const historyLimit = 5;

// Put newly encrypted values into a copy of the item. Every other ciphertext,
// including older history that no longer opens, stays exactly as it was.
export function patch(item, { values = [], history = [], uris }) {
  const next = structuredClone(item);
  for (const [path, value] of values) {
    const parent = path.slice(0, -1).reduce((node, key) => node[key], next);
    parent[path.at(-1)] = value;
  }
  if (uris)
    next.login.uris = uris.map((entry) =>
      typeof entry === "number" ? item.login.uris[entry] : entry,
    );
  if (history.length > 0)
    next.passwordHistory = [...history, ...(item.passwordHistory ?? [])].slice(0, historyLimit);
  const names = new Set(values.map(([path]) => path[0]));
  if (uris) names.add("login");
  if (history.length > 0) names.add("passwordHistory");
  return Object.fromEntries([...names].map((name) => [name, next[name]]));
}

// Build the provider's update from the encrypted record itself. Whatever the
// change does not name keeps its exact stored text.
export function updateOf(item, change) {
  check(!item.organizationId && kinds[item.type - 1]);
  const request = {
    type: item.type,
    folderId: item.folderId ?? null,
    favorite: item.favorite,
    reprompt: item.reprompt,
    key: item.key ?? null,
    lastKnownRevisionDate: item.revisionDate,
    archivedDate: item.archivedDate ?? null,
  };
  for (const name of ["name", "notes", ...kinds, "fields", "passwordHistory", "data"])
    if (!empty(item[name])) request[name] = item[name];
  // Providers leave files alone that the request does not name. Old files
  // have no key of their own, and naming one would need a key.
  const files = (item.attachments ?? []).filter(({ id, fileName, key }) => id && fileName && key);
  if (files.length > 0)
    request.attachments2 = Object.fromEntries(
      files.map(({ id, fileName, key }) => [id, { fileName, key }]),
    );
  const next = { ...request, ...change };
  return next.sshKey ? { ...next, sshKey: sshKeyOf(next.sshKey) } : next;
}
