// What Vault accepts from the tools. The tools build their own arguments from
// the same parts, with defaults and a text for the agent.
import * as v from "valibot";
import { searchFilter } from "./filter.mjs";
import { digest, ownId, text, uuid, webUri } from "./schemas.mjs";
import { contents, slotNames } from "./values.mjs";

export const itemName = text(200);
export const username = text(320);
export const longText = text(5000);
export const fieldText = text(2000, 0);
export const siteUris = (max) => v.pipe(v.array(webUri), v.maxLength(max));
// Also one that Bitwarden took from elsewhere, such as an app's.
export const savedUris = v.pipe(v.array(text(2000)), v.maxLength(20));

// The rules for a generated value. `of` can give a part its default.
export const policy = (min, of = (schema) => schema) =>
  v.pipe(
    v.strictObject({
      length: of(v.pipe(v.number(), v.integer(), v.minValue(min), v.maxValue(128)), 20),
      uppercase: of(v.boolean(), true),
      lowercase: of(v.boolean(), true),
      digits: of(v.boolean(), true),
      symbols: of(v.boolean(), true),
    }),
    v.check(({ length: _length, ...classes }) => Object.values(classes).includes(true)),
  );
const passwordLength = 8;
export const passwordPolicy = (of) => policy(passwordLength, of);
/** A hidden custom field can also hold a short PIN. */
export const secretPolicy = (of) => policy(4, of);

// Only a custom field has a name, and each value may appear once. So the order
// of a list has no meaning.
function distinct(list) {
  const seen = new Set(list.map(({ field, name }) => JSON.stringify([field, name ?? null])));
  return (
    seen.size === list.length &&
    list.every(({ field, name }) => (field === "custom") === (typeof name === "string"))
  );
}
/** One to twenty fields of an item, each with these further entries. */
export const targets = (entries) =>
  v.pipe(
    v.array(v.strictObject({ field: v.picklist(slotNames), ...entries })),
    v.minLength(1),
    v.maxLength(20),
    v.check(distinct),
  );
/** Each field gets a value or a rule to generate one, which not every field can have. */
export const assigned = v.check((list) =>
  list.every(({ field, value, generate }) => {
    if (!generate) return true;
    if (value !== undefined && value !== null) return false;
    return field === "custom" || (field === "password" && generate.length >= passwordLength);
  }),
);

/** The kinds of item with their properties, such as `card` with a `number`. */
export const contentEntries = Object.fromEntries(
  Object.entries(contents).map(([kind, names]) => {
    const values = v.strictObject(
      Object.fromEntries(names.map((name) => [name, v.exactOptional(longText)])),
    );
    // Vault generates an SSH key if none is given.
    const filled = v.check((given) => kind === "sshKey" || Object.keys(given).length > 0);
    return [kind, v.pipe(values, filled)];
  }),
);
export const oneKind = v.check(
  (given) => Object.keys(contents).filter((kind) => given[kind] !== undefined).length === 1,
);
const content = v.pipe(
  v.strictObject(
    Object.fromEntries(
      Object.entries(contentEntries).map(([kind, schema]) => [kind, v.exactOptional(schema)]),
    ),
  ),
  oneKind,
);

const item = { id: uuid };
const folderId = v.nullable(uuid);
const notes = v.nullable(longText);
const target = { name: v.nullable(itemName) };
// The journal identifies a change by its arguments in this order, so keep it.
const args = {
  "create-login": v.strictObject({
    name: itemName,
    username: v.nullable(username),
    uris: siteUris(10),
    notes,
    folderId,
    password: passwordPolicy(),
  }),
  "add-field": v.pipe(
    v.strictObject({
      ...item,
      name: itemName,
      type: v.picklist(["text", "boolean", "hidden"]),
      value: v.nullable(fieldText),
      generate: v.nullable(secretPolicy()),
    }),
    v.check(({ type, value, generate }) => {
      if (type === "boolean" && value !== "true" && value !== "false") return false;
      return generate === null ? value !== null : value === null && type === "hidden";
    }),
  ),
  "create-note": v.strictObject({ name: itemName, notes: longText, folderId }),
  "create-item": v.strictObject({ name: itemName, notes, folderId, content }),
  "create-folder": v.strictObject({ name: itemName }),
  "rename-folder": v.strictObject({ ...item, name: itemName }),
  "delete-folder": v.strictObject(item),
  move: v.strictObject({ ...item, folderId }),
  favorite: v.strictObject({ ...item, favorite: v.boolean() }),
  archive: v.strictObject(item),
  unarchive: v.strictObject(item),
  trash: v.strictObject(item),
  restore: v.strictObject(item),
  "set-values": v.strictObject({
    ...item,
    values: v.pipe(
      targets({
        ...target,
        value: v.nullable(longText),
        // The WASM module sees whether a custom field is hidden, and refuses otherwise.
        generate: v.nullable(secretPolicy()),
      }),
      assigned,
    ),
    overwrite: v.boolean(),
  }),
  "edit-uris": v.pipe(
    v.strictObject({ ...item, add: siteUris(20), remove: savedUris }),
    v.check(({ add, remove }) => add.length + remove.length > 0),
  ),
  "restore-values": v.strictObject({ ...item, version: ownId, targets: targets(target) }),
  "restore-uris": v.strictObject({ ...item, version: ownId }),
};

/** Every change that Recludat can make, as its records name them. */
export const operations = Object.keys(args);
export const changeRequest = v.variant(
  "op",
  Object.entries(args).map(([op, schema]) =>
    v.strictObject({ op: v.literal(op), snapshot: digest, args: schema }),
  ),
);

const snapshot = v.nullable(digest);
const page = {
  snapshot,
  offset: v.pipe(v.number(), v.integer(), v.minValue(0), v.maxValue(9999)),
};
/** What reads the account. Only the first page can come without a snapshot. */
export const accountRead = v.pipe(
  v.variant("op", [
    v.strictObject({ op: v.literal("item"), snapshot, id: uuid, totp: v.boolean() }),
    v.strictObject({ op: v.literal("search"), ...page, filter: searchFilter }),
    v.strictObject({ op: v.literal("folders"), ...page }),
  ]),
  v.check(({ offset = 0, snapshot: known }) => offset === 0 || known !== null),
);
export const historyRead = v.strictObject({
  op: v.literal("history"),
  snapshot,
  id: uuid,
  before: v.nullable(ownId),
});
export const changesRead = v.strictObject({
  op: v.literal("changes"),
  id: v.nullable(uuid),
  before: v.nullable(ownId),
});
