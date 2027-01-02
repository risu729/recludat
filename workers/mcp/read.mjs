import * as v from "valibot";
import { filterEntries, hasTerms, kinds, maxRows } from "../filter.mjs";
import { newer, operations, secretNames, secrets, slotNames } from "../values.mjs";
import { shownField, visibleField, visibleUri } from "../visible.mjs";
import { check } from "../wire.mjs";

const uuid = v.pipe(v.string(), v.regex(/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/));
const snapshot = v.pipe(v.string(), v.regex(/^[0-9a-f]{64}$/));
const version = v.pipe(
  v.string(),
  v.regex(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/),
);
// What an agent reads about one argument.
const about = (schema, text) => v.pipe(schema, v.description(text));
const inputPage = {
  offset: v.optional(
    about(
      v.pipe(v.number(), v.integer(), v.minValue(0), v.maxValue(9999)),
      "nextOffset of the previous page. Repeat all other arguments of that call.",
    ),
  ),
  snapshot: v.optional(about(snapshot, "With offset, the snapshot of the previous page.")),
};
const before = v.optional(
  about(version, "nextBefore of the previous reply, to get older entries. Omit for the newest."),
);
const filterGuide = {
  query:
    'Text to find, as one substring of one value, or a list of up to ten texts to find any of, such as ["京都", "Kyoto"]. Omit it to browse. Spelling differences do not matter: width, case, hiragana or katakana, spaces, hyphens, older kanji, and 1丁目2番3号 or 1-2-3. Only in a number of fewer than seven digits do hyphens matter. Never search for a password or another secret.',
  queryMode:
    "literal, the default, finds the whole query in one value. With allTerms, every term between spaces must occur in the same item, possibly in different values. It needs query.",
  fields:
    "Conditions on custom fields. All must hold, and the reply has the matching fields of each item. name is the field's whole name, apart from spelling differences, or a list of names of which one must fit. match is present by default, missing for items without such a field, or any for all items, with the field where they have it. value, only with present, is text to find in the field's value, or true or false. A hidden field is found by its name, and its value never matches.",
  favorite: "true for favorites only, false for all others.",
  folderId: "The ID of a folder from list_folders, or null for items without a folder.",
  state: "active, the default, leaves out archived items and the trash.",
  kind: "Only items of this kind.",
  limit: "Items per page, 100 by default.",
};
const filter = Object.fromEntries(
  Object.entries(filterEntries).map(([name, schema]) => [name, about(schema, filterGuide[name])]),
);
export const inputs = {
  search_items: v.pipe(v.strictObject({ ...filter, ...inputPage }), hasTerms),
  get_item: v.strictObject({
    id: about(uuid, "The item's ID from search_items."),
    snapshot: v.optional(
      about(snapshot, "The snapshot from search_items, to fail if the vault has changed since."),
    ),
    totp: v.optional(
      about(
        v.boolean(),
        "true also returns the current one-time code. Only if the user explicitly asks for that code.",
      ),
    ),
  }),
  list_folders: v.strictObject(inputPage),
  list_item_history: v.strictObject({
    id: about(uuid, "The ID of an item, or of a folder to list its earlier names."),
    before,
    snapshot: v.optional(
      about(snapshot, "The snapshot of an earlier read, to fail if the vault has changed since."),
    ),
  }),
  list_changes: v.strictObject({
    id: v.optional(about(uuid, "The ID of one item or folder. Omit for all changes.")),
    before,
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
// What a withheld value may tell. Null stands for a value that does not exist.
const length = v.pipe(v.number(), v.safeInteger(), v.minValue(1));
const characters = v.pipe(
  v.array(v.picklist(["lowercase", "uppercase", "digits", "symbols", "space", "other"])),
  v.minLength(1),
  v.maxLength(6),
);
const facts = v.strictObject({ length: v.nullable(length), characters: v.nullable(characters) });
const hidden = v.nullable(facts);
const matchRules = ["domain", "host", "startsWith", "exact", "regularExpression", "never"];
const common = {
  id: uuid,
  name: text,
  type: v.picklist([1, 2, 3, 4, 5, 6, 7, 8]),
  folderId: v.nullable(uuid),
  organizationId: v.nullable(uuid),
  collectionIds: v.array(uuid),
  favorite: v.boolean(),
  revisionDate: text,
  archived: v.boolean(),
  deleted: v.boolean(),
  username: optionalText,
  uris: v.array(
    v.strictObject({
      uri: optionalText,
      match: v.nullable(v.pipe(v.number(), v.integer(), v.minValue(0), v.maxValue(5))),
    }),
  ),
  hasTotp: v.boolean(),
  cardNumber: v.nullable(cardNumber),
};
const folder = v.strictObject({ id: uuid, name: text, revisionDate: text });
const field = v.variant("type", [
  v.strictObject({ type: v.literal("hidden"), name: optionalText, hidden }),
  v.strictObject({ type: v.literal("text"), name: optionalText, hidden }),
  v.strictObject({
    type: v.literal("linked"),
    name: optionalText,
    linkedId: v.optional(v.pipe(v.number(), v.integer(), v.minValue(100), v.maxValue(499))),
    hidden,
  }),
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
const newerKinds = Object.fromEntries(
  Object.entries(newer).map(([kind, names]) => [
    kind,
    v.nullable(v.strictObject(Object.fromEntries(names.map((key) => [key, optionalText])))),
  ]),
);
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
const kept = {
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
            hidden: v.optional(hidden),
          }),
        ),
      }),
    ),
    v.maxLength(10),
  ),
};
const history = v.strictObject({ snapshot, ...kept });
const detail = v.strictObject({
  snapshot,
  unsupportedCount,
  history: v.nullable(v.strictObject(kept)),
  item: v.strictObject({
    ...common,
    creationDate: text,
    archivedDate: optionalText,
    deletedDate: optionalText,
    passwordRevisionDate: optionalText,
    reprompt: v.boolean(),
    autofillOnPageLoad: v.nullable(v.boolean()),
    httpAuthenticationEnabled: v.nullable(v.boolean()),
    attachments: v.array(
      v.strictObject({
        fileName: optionalText,
        size: v.nullable(v.pipe(v.number(), v.safeInteger(), v.minValue(0))),
      }),
    ),
    passwordHistory: v.array(
      v.strictObject({ lastUsedDate: text, field: optionalText, hidden: facts }),
    ),
    hidden: v.partial(
      v.strictObject(Object.fromEntries(secretNames.map((slot) => [slot, hidden]))),
    ),
    notes: optionalText,
    fields: v.array(field),
    card: v.nullable(card),
    identity: v.nullable(identity),
    ...newerKinds,
    unreadable: v.array(v.picklist(Object.values(newer).flat())),
    passkeys: v.array(passkey),
    totp: v.nullable(code),
  }),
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
const position = v.pipe(v.number(), v.safeInteger(), v.minValue(0), v.maxValue(10000));
const page = { snapshot, unsupportedCount, offset: position, total: position };
const folderPage = v.strictObject({
  ...page,
  items: v.pipe(v.array(folder), v.maxLength(64)),
});
// Search results show at most the start of a long value.
const excerpt = v.pipe(v.string(), v.maxLength(300));
const shown = {
  name: optionalText,
  value: v.nullable(v.union([excerpt, v.boolean()])),
  truncated: v.optional(v.literal(true)),
};
const concealed = { name: optionalText, hidden };
const { id, name, type, folderId, favorite, revisionDate, username, hasTotp } = common;
const row = v.strictObject({
  id,
  name,
  type,
  folderId,
  favorite,
  revisionDate,
  username,
  hasTotp,
  cardNumber: common.cardNumber,
  state: v.picklist(["active", "archived", "trash"]),
  hosts: v.array(text),
  matches: v.pipe(
    v.array(
      v.union([
        v.strictObject({
          in: v.picklist(["field", "notes", "uri", "passkey", ...kinds.slice(2)]),
          ...shown,
        }),
        v.strictObject({ in: v.literal("field"), ...concealed }),
      ]),
    ),
    v.maxLength(5),
  ),
  fields: v.array(
    v.union([
      v.strictObject({ type: v.picklist(["text", "boolean", "linked"]), ...shown }),
      v.strictObject({ type: v.picklist(["text", "hidden", "linked"]), ...concealed }),
    ]),
  ),
});
const searchPage = v.strictObject({
  ...page,
  next: position,
  items: v.pipe(v.array(row), v.maxLength(maxRows)),
});

function assertDetails(item, input, now) {
  check(item.id === input.id);
  if (item.type !== 3) check(item.cardNumber === null);
  // Only the type's own properties are there. An old card or identity can lack them.
  const own = kinds[item.type - 1];
  check(kinds.slice(2).every((kind) => kind === own || item[kind] === null));
  check(item.unreadable.every((key) => newer[own]?.includes(key) && item[own][key] === null));
  if (item.type !== 1)
    check(!item.hasTotp && item.username === null && !item.uris.length && !item.passkeys.length);
  const named = Object.keys(item.hidden);
  check(named.length === secrets[item.type].length);
  check(named.every((slot) => secrets[item.type].includes(slot)));
  for (const f of item.fields) {
    if (f.type === "linked" && "value" in f) check(Math.floor(f.linkedId / 100) === item.type);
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

// Apply the same rules to an old value as to the current one.
function oldValue({ field, name, withheld, oldValue: value, hidden: old }) {
  const target = name === null ? { field } : { field, name };
  check(withheld ? value === null : old === undefined);
  check(!secretNames.includes(field) || withheld);
  check(Array.isArray(value) === (field === "uris" && !withheld));
  if (field === "uris" && !withheld)
    return { ...target, withheld, oldValue: value.flatMap(visibleUri) };
  if (withheld || (field === "custom" && !visibleField({ value })))
    return { ...target, withheld: true, ...(old === undefined ? {} : { hidden: old }) };
  return { ...target, withheld, oldValue: value };
}

function showVersions(versions) {
  return versions.map(({ id: from, savedAt, restoredFrom, written, ...rest }) => ({
    version: from,
    savedAt: new Date(savedAt).toISOString(),
    ...rest,
    ...(restoredFrom ? { restoredFrom } : {}),
    written: written.map(oldValue),
  }));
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
    versions: showVersions(output.versions),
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

function assertPage({ snapshot: stamp, offset, total, items }, start, expected) {
  check(offset === start && (!expected || stamp === expected));
  check((total === 0 && offset === 0) || offset < total);
  check(new Set(items.map((item) => item.id)).size === items.length);
}

async function listFolders({ offset = 0 }, expected, source) {
  check(offset === 0 || expected !== null);
  const output = v.parse(
    folderPage,
    await source.read({ op: "folders", offset, snapshot: expected }),
  );
  assertPage(output, offset, expected);
  const { total, items } = output;
  check(items.length === Math.min(64, total - offset));
  const next = offset + items.length;
  return {
    snapshot: output.snapshot,
    ...coverage(output.unsupportedCount, next === total),
    nextOffset: next < total ? next : null,
    folders: items,
  };
}

async function searchItems({ offset = 0, snapshot: expected = null, ...filter }, source) {
  check(offset === 0 || expected !== null);
  const output = v.parse(
    searchPage,
    await source.read({ op: "search", offset, snapshot: expected, filter }),
  );
  assertPage(output, offset, expected);
  const { total, next, items } = output;
  check(total + output.unsupportedCount <= 10_000);
  check(next <= total && next - offset >= items.length && (next > offset || total === 0));
  check(items.every((item) => item.type === 3 || item.cardNumber === null));
  return {
    snapshot: output.snapshot,
    ...coverage(output.unsupportedCount, next === total),
    nextOffset: next < total ? next : null,
    items: items.map(({ type: kind, matches, fields, ...item }) => ({
      ...item,
      kind: kinds[kind - 1],
      ...(filter.query === undefined ? {} : { matches }),
      ...(filter.fields === undefined ? {} : { fields }),
    })),
  };
}

/** `send` passes a typed read on and gives its answer. */
export async function readTool(name, args, send, now = Date.now) {
  check(Object.hasOwn(inputs, name));
  // Null says only that Vault has no answer. Its own log has the reason.
  const source = {
    async read(request) {
      const answer = await send(request);
      check(answer !== null, "no answer from Vault");
      return answer;
    },
  };
  const input = v.parse(inputs[name], args);
  if (name === "list_changes") return await readChanges(input, source);
  const expected = input.snapshot ?? null;
  if (name === "list_item_history") return await readHistory(input, expected, source);
  if (name === "get_item") {
    const {
      snapshot: stamp,
      item,
      unsupportedCount: count,
      history: found,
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
        uris: item.uris.map(({ uri, match }) => ({
          uri: visibleUri(uri ?? "")[0] ?? null,
          match: match === null ? null : matchRules[match],
        })),
        fields: item.fields.map(shownField),
        kind: kinds[item.type - 1],
      },
      history: found && {
        versions: showVersions(found.versions),
        more: found.more,
        nextBefore: found.more ? (found.versions.at(-1)?.id ?? null) : null,
      },
    };
  }
  return name === "list_folders"
    ? await listFolders(input, expected, source)
    : await searchItems(input, source);
}
