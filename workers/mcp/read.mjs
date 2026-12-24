import * as v from "valibot";
import { operations, slotNames } from "../values.mjs";
import { check } from "../wire.mjs";

const uuid = v.pipe(v.string(), v.regex(/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/));
const snapshot = v.pipe(v.string(), v.regex(/^[0-9a-f]{64}$/));
const version = v.pipe(
  v.string(),
  v.regex(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/),
);
const inputPage = {
  offset: v.optional(v.pipe(v.number(), v.integer(), v.minValue(0), v.maxValue(9999))),
  snapshot: v.optional(snapshot),
};
export const inputs = {
  search_items: v.strictObject({
    query: v.optional(v.pipe(v.string(), v.minLength(1), v.maxLength(256))),
    queryMode: v.optional(v.picklist(["literal", "allTerms"])),
    favorite: v.optional(v.boolean()),
    folderId: v.optional(v.nullable(uuid)),
    state: v.optional(v.picklist(["active", "archived", "trash", "all"])),
    kind: v.optional(v.picklist(["login", "note", "card", "identity"])),
    ...inputPage,
  }),
  get_item: v.strictObject({
    id: uuid,
    snapshot: v.optional(snapshot),
    totp: v.optional(v.boolean()),
  }),
  list_folders: v.strictObject(inputPage),
  list_item_history: v.strictObject({
    id: uuid,
    before: v.optional(version),
    snapshot: v.optional(snapshot),
  }),
  list_changes: v.strictObject({
    id: v.optional(uuid),
    before: v.optional(version),
  }),
};

// Validate the private service reply as strictly as the request. A new SDK
// property cannot silently become an MCP result or influence search.
const text = v.pipe(v.string(), v.maxLength(100000));
const optionalText = v.nullable(text);
// Fixed lengths keep a longer part of the number from passing through.
const cardNumber = v.strictObject({
  first6: v.nullable(v.pipe(v.string(), v.regex(/^[0-9]{6}$/))),
  last4: v.pipe(v.string(), v.regex(/^[0-9]{4}$/)),
});
const common = {
  id: uuid,
  name: text,
  type: v.picklist([1, 2, 3, 4]),
  folderId: v.nullable(uuid),
  organizationId: v.nullable(uuid),
  collectionIds: v.array(uuid),
  favorite: v.boolean(),
  revisionDate: text,
  archived: v.boolean(),
  deleted: v.boolean(),
  username: optionalText,
  uris: v.array(text),
  hasTotp: v.boolean(),
  cardNumber: v.nullable(cardNumber),
};
const row = v.strictObject(common);
const folder = v.strictObject({ id: uuid, name: text, revisionDate: text });
const field = v.variant("type", [
  v.strictObject({ type: v.literal("text"), name: optionalText, value: optionalText }),
  v.strictObject({
    type: v.literal("boolean"),
    name: optionalText,
    value: v.nullable(v.boolean()),
  }),
  v.strictObject({
    type: v.literal("linked"),
    name: optionalText,
    value: optionalText,
    linkedId: v.picklist([
      100, 300, 301, 302, 304, 400, 401, 402, 403, 404, 405, 406, 407, 408, 409, 410, 411, 412, 413,
      414, 415, 416, 417, 418,
    ]),
  }),
]);
const card = v.strictObject({
  cardholderName: optionalText,
  brand: optionalText,
  expMonth: optionalText,
  expYear: optionalText,
});
const identity = v.strictObject({
  title: optionalText,
  firstName: optionalText,
  middleName: optionalText,
  lastName: optionalText,
  address1: optionalText,
  address2: optionalText,
  address3: optionalText,
  city: optionalText,
  state: optionalText,
  postalCode: optionalText,
  country: optionalText,
  company: optionalText,
  email: optionalText,
  phone: optionalText,
  ssn: optionalText,
  username: optionalText,
  passportNumber: optionalText,
  licenseNumber: optionalText,
});
const passkey = v.strictObject({
  rpId: text,
  rpName: optionalText,
  userName: optionalText,
  userDisplayName: optionalText,
  creationDate: text,
});
const code = v.strictObject({
  value: v.pipe(v.string(), v.regex(/^[0-9]{6,10}$/)),
  period: v.pipe(v.number(), v.integer(), v.minValue(1), v.maxValue(86400)),
  validUntilMs: v.pipe(v.number(), v.safeInteger()),
});
const unsupportedCount = v.pipe(v.number(), v.safeInteger(), v.minValue(0), v.maxValue(10_000));
const detail = v.strictObject({
  snapshot,
  unsupportedCount,
  item: v.strictObject({
    ...common,
    notes: optionalText,
    fields: v.array(field),
    card: v.nullable(card),
    identity: v.nullable(identity),
    passkeys: v.array(passkey),
    totp: v.nullable(code),
  }),
});
const history = v.strictObject({
  snapshot,
  more: v.boolean(),
  versions: v.pipe(
    v.array(
      v.strictObject({
        id: version,
        savedAt: v.pipe(v.number(), v.safeInteger(), v.minValue(0)),
        operation: v.picklist(["set", "restore"]),
        restoredFrom: v.nullable(version),
        readable: v.boolean(),
        written: v.array(
          v.strictObject({
            field: v.picklist([...slotNames, "uris"]),
            name: optionalText,
            withheld: v.boolean(),
            oldValue: v.nullable(v.union([text, v.boolean(), v.array(text)])),
          }),
        ),
      }),
    ),
    v.maxLength(10),
  ),
});
const time = v.pipe(v.number(), v.safeInteger(), v.minValue(0));
const revision = v.nullable(v.pipe(v.string(), v.maxLength(64)));
const recorded = v.strictObject({
  more: v.boolean(),
  changes: v.pipe(
    v.array(
      v.strictObject({
        id: version,
        sentAt: time,
        operation: v.picklist(operations),
        target: v.nullable(uuid),
        status: v.picklist(["done", "not-applied", "conflict", "unknown"]),
        own: v.boolean(),
        before: revision,
        after: revision,
      }),
    ),
    v.maxLength(50),
  ),
});
function page(schema) {
  return v.strictObject({
    snapshot,
    unsupportedCount,
    offset: v.pipe(v.number(), v.safeInteger(), v.minValue(0)),
    total: v.pipe(v.number(), v.safeInteger(), v.minValue(0), v.maxValue(10000)),
    items: v.pipe(v.array(schema), v.maxLength(64)),
  });
}
const folderPage = page(folder);
const itemPage = page(row);
const kinds = ["login", "note", "card", "identity"];

function domains(uris) {
  const hosts = new Set();
  for (const uri of uris) {
    if (!URL.canParse(uri)) continue;
    const url = new URL(uri);
    if (url.protocol === "https:" || url.protocol === "http:") hosts.add(url.hostname);
  }
  return [...hosts];
}

function summarize(item) {
  const { id, name, folderId, favorite, revisionDate, username, hasTotp, cardNumber } = item;
  return {
    id,
    name,
    folderId,
    favorite,
    revisionDate,
    username,
    hasTotp,
    cardNumber,
    kind: kinds[item.type - 1],
    state: item.deleted ? "trash" : item.archived ? "archived" : "active",
    hosts: domains(item.uris),
  };
}

function normalize(value) {
  return value.normalize("NFKC").toLowerCase();
}

function searchTerms(input) {
  const query = input.query === undefined ? "" : normalize(input.query);
  if (input.queryMode !== "allTerms") return query ? [query] : [];
  // An empty conjunction would match every item. Browsing must be explicit.
  const words = query.trim();
  check(words.length > 0);
  return words.split(/\s+/u);
}

function matches(item, input, terms) {
  if (input.state !== "all" && item.state !== (input.state ?? "active")) return false;
  if (input.kind !== undefined && input.kind !== item.kind) return false;
  if (input.favorite !== undefined && input.favorite !== item.favorite) return false;
  if (input.folderId !== undefined && input.folderId !== item.folderId) return false;
  if (!terms.length) return true;
  // Both modes search the same explicit projection. A term never crosses fields.
  const fields = [item.name, item.username ?? "", ...item.hosts].map(normalize);
  return terms.every((term) => fields.some((value) => value.includes(term)));
}
function assertDetails(item, input, now) {
  check(item.id === input.id);
  if (item.type !== 3) check(item.card === null && item.cardNumber === null);
  if (item.type !== 4) check(item.identity === null);
  if (item.type !== 1)
    check(!item.hasTotp && item.username === null && !item.uris.length && !item.passkeys.length);
  for (const f of item.fields) {
    if (f.type === "linked") check(Math.floor(f.linkedId / 100) === item.type);
  }
  if (item.totp !== null) {
    const { period, validUntilMs } = item.totp;
    check(input.totp === true && item.hasTotp && !item.archived && !item.deleted);
    check(validUntilMs > now && validUntilMs - now <= period * 1000);
  }
}

// The mapper cannot report items that the server omitted from /sync.
// Report received-envelope coverage even on empty or singleton results.
function coverage(count, last = true) {
  return {
    coverage: "received-envelope",
    unsupportedCount: count,
    complete: count === 0 && last,
  };
}

function otpUri(text, url) {
  return (
    ["otpauth:", "otpauth-migration:", "steam:"].includes(url?.protocol) ||
    /^(?:otpauth(?:-migration)?|steam):/iu.test(text.replace(/^[\s\p{Cc}]+/u, ""))
  );
}

export function visibleField(field) {
  const { value } = field;
  if (typeof value !== "string") return true;
  const normalized = value.replace(/^[\s\p{Cc}]+/u, "");
  const url = URL.parse(normalized);
  if (otpUri(normalized, url) || url?.username || url?.password) return false;
  // A scheme-relative or malformed authority can contain credentials even
  // when it cannot be parsed as a standalone URL.
  return url !== null || !/^(?:[a-z][a-z0-9+.-]*:)?\/\/[^/?#]*@/iu.test(normalized);
}

function visibleUri(raw) {
  // WHATWG parsing normalizes scheme case and leading ASCII controls.
  // Omit opaque, invalid or OTP URIs. Strip userinfo without dropping
  // ordinary query parameters or fragments.
  const url = URL.parse(raw);
  if (!url?.hostname || otpUri(raw, url)) return [];
  if (!url.username && !url.password) return [raw];
  url.username = "";
  url.password = "";
  return [url.href];
}

// Apply the same rules to an old value as to the current one.
function oldValue({ field, name, withheld, oldValue: value }) {
  const target = name === null ? { field } : { field, name };
  check(!withheld || value === null);
  check(!["password", "totp", "number", "code"].includes(field) || withheld);
  check(Array.isArray(value) === (field === "uris" && !withheld));
  if (field === "uris" && !withheld)
    return { ...target, withheld, oldValue: value.flatMap(visibleUri) };
  if (withheld || (field === "custom" && !visibleField({ value })))
    return { ...target, withheld: true };
  return { ...target, withheld, oldValue: value };
}

async function readHistory({ id, before = null }, expected, source) {
  const output = v.parse(
    history,
    await source.read({ op: "history", id, before, snapshot: expected }),
  );
  check(!expected || output.snapshot === expected);
  check(!output.more || output.versions.length > 0);
  return {
    snapshot: output.snapshot,
    versions: output.versions.map(({ id: from, savedAt, restoredFrom, written, ...rest }) => ({
      version: from,
      savedAt: new Date(savedAt).toISOString(),
      ...rest,
      ...(restoredFrom ? { restoredFrom } : {}),
      written: written.map(oldValue),
    })),
    nextBefore: output.more ? output.versions.at(-1).id : null,
  };
}

// Every client behind the Portal shares one grant, so no record can name one.
async function readChanges({ id = null, before = null }, source) {
  const output = v.parse(recorded, await source.read({ op: "changes", id, before }));
  check(!output.more || output.changes.length > 0);
  check(output.changes.every((change) => !change.own || change.status === "done"));
  check(id === null || output.changes.every((change) => change.target === id));
  return {
    changes: output.changes.map((change) => ({
      operationId: change.id,
      sentAt: new Date(change.sentAt).toISOString(),
      operation: change.operation,
      id: change.target,
      status: change.status,
      changedBy: change.own ? "recludat" : "unknown",
      client: "unknown",
      revisionBefore: change.before,
      revisionAfter: change.after,
    })),
    nextBefore: output.more ? output.changes.at(-1).id : null,
  };
}

export async function readTool(name, args, source, now = Date.now) {
  check(Object.hasOwn(inputs, name));
  const input = v.parse(inputs[name], args);
  if (name === "list_changes") return await readChanges(input, source);
  const expected = input.snapshot ?? null;
  if (name === "list_item_history") return await readHistory(input, expected, source);
  if (name === "get_item") {
    const {
      snapshot: stamp,
      item,
      unsupportedCount: count,
    } = v.parse(
      detail,
      await source.read({
        op: "item",
        id: input.id,
        snapshot: expected,
        totp: input.totp === true,
      }),
    );
    check(count < 10_000 && (!expected || stamp === expected));
    assertDetails(item, input, now());
    return {
      snapshot: stamp,
      ...coverage(count),
      item: {
        ...item,
        uris: item.uris.flatMap(visibleUri),
        fields: item.fields.filter(visibleField),
        kind: kinds[item.type - 1],
      },
    };
  }
  const offset = input.offset ?? 0;
  check(offset === 0 || expected !== null);
  const folders = name === "list_folders";
  const terms = folders ? [] : searchTerms(input);
  const p = v.parse(
    folders ? folderPage : itemPage,
    await source.read({
      op: folders ? "folders" : "items",
      offset,
      snapshot: expected,
    }),
  );
  check(p.offset === offset && (!expected || p.snapshot === expected));
  check(folders || p.total + p.unsupportedCount <= 10_000);
  check((p.total === 0 && offset === 0) || offset < p.total);
  check(p.items.length === Math.min(64, p.total - offset));
  check(new Set(p.items.map((x) => x.id)).size === p.items.length);
  check(folders || p.items.every((x) => x.type === 3 || x.cardNumber === null));
  const rows = folders
    ? p.items
    : p.items.map(summarize).filter((item) => matches(item, input, terms));
  const next = offset + p.items.length;
  return {
    snapshot: p.snapshot,
    ...coverage(p.unsupportedCount, next === p.total),
    nextOffset: next < p.total ? next : null,
    ...(folders ? { folders: rows } : { items: rows }),
  };
}
