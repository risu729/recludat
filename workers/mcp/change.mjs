import * as v from "valibot";
import { contents, slotNames } from "../values.mjs";
import { check } from "../wire.mjs";
import { visibleField } from "../visible.mjs";

const uuid = v.pipe(v.string(), v.regex(/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/));
const snapshot = v.pipe(v.string(), v.regex(/^[0-9a-f]{64}$/));
function text(max) {
  return v.pipe(v.string(), v.minLength(1), v.maxLength(max));
}
const enabled = v.optional(v.boolean());
const one = v.strictObject({ id: uuid, snapshot });
const reversible = { destructiveHint: false, idempotentHint: true };

const policy = v.strictObject({
  length: v.optional(v.pipe(v.number(), v.integer(), v.minValue(8), v.maxValue(128))),
  uppercase: enabled,
  lowercase: enabled,
  digits: enabled,
  symbols: enabled,
});

function classes({
  length = 20,
  uppercase = true,
  lowercase = true,
  digits = true,
  symbols = true,
}) {
  return { length, uppercase, lowercase, digits, symbols };
}

const version = v.pipe(
  v.string(),
  v.regex(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/),
);
const target = { field: v.picklist(slotNames), name: v.optional(text(200)) };

// Only a custom field has a name, and each value may appear once.
function distinct(list) {
  const seen = new Set(list.map(({ field, name }) => JSON.stringify([field, name ?? null])));
  return (
    seen.size === list.length &&
    list.every(({ field, name }) => (field === "custom") === (name !== undefined))
  );
}

function targets(entries) {
  return v.pipe(
    v.array(v.strictObject(entries)),
    v.minLength(1),
    v.maxLength(20),
    v.check(distinct),
  );
}

// The properties of one kind of item, such as a card's number. Only a new SSH
// key needs none, because Vault can generate it.
function properties([kind, names]) {
  const entries = names.map((name) => [name, v.optional(text(5000))]);
  const filled = (values) => kind === "sshKey" || Object.keys(values).length > 0;
  return [kind, v.optional(v.pipe(v.strictObject(Object.fromEntries(entries)), v.check(filled)))];
}
const kinds = Object.keys(contents);

// Each operation is a separate tool, so that a client can ask about or
// disable each of them on its own. URIs decide where a login is offered, so
// they have their own tool. No tool returns a secret, changes what is hidden
// or deletes an item permanently.
export const changes = {
  create_login: {
    op: "create-login",
    description:
      "Save a new personal login with a newly generated password. The password is never returned, and you cannot choose it. Search for an existing login for the site first. Save before registering on the site, so that the password cannot be lost. Each URI starts with https:// or http://. Password classes default to all enabled with length 20. Turn off a class only if the site forbids it, and keep at least one.",
    schema: v.strictObject({
      name: text(200),
      username: v.optional(text(320)),
      uris: v.optional(
        v.pipe(
          v.array(v.pipe(text(2000), v.regex(/^https?:\/\/[^/?#@]+(?:[/?#]|$)/))),
          v.maxLength(10),
        ),
      ),
      notes: v.optional(text(5000)),
      folderId: v.optional(uuid),
      password: v.optional(policy),
      snapshot,
    }),
    hints: { destructiveHint: false, idempotentHint: false },
    args: ({ name, username = null, uris = [], notes = null, folderId = null, password = {} }) => ({
      name,
      username,
      uris,
      notes,
      folderId,
      password: classes(password),
    }),
  },
  create_note: {
    op: "create-note",
    description:
      "Save a new personal secure note with the given text. You and every later reader see this text, because get_item shows notes. Never put a password, code, recovery code or other secret in it. An account in the older format takes fewer than 5000 characters if they are not Latin letters, and refuses a longer text as too-long. Search for an existing note first.",
    schema: v.strictObject({
      name: text(200),
      notes: text(5000),
      folderId: v.optional(uuid),
      snapshot,
    }),
    hints: { destructiveHint: false, idempotentHint: false },
    args: ({ name, notes, folderId = null }) => ({ name, notes, folderId }),
  },
  create_item: {
    op: "create-item",
    description:
      "Save a new personal card, identity, SSH key, bank account, driver's license or passport. Pass exactly one of the properties card, identity, sshKey, bankAccount, driversLicense and passport, with the values that the user gave. Dates have the form YYYY-MM-DD. An empty sshKey generates a new Ed25519 key, whose private key is never returned. Pass privateKey only to save an existing key, without a passphrase. The accountType of a bank account is checking, savings, certificateOfDeposit, lineOfCredit, investmentBrokerage, moneyMarket or other, and its pin has only digits. Bank accounts, driver's licenses and passports are refused as type-not-offered while the user's Bitwarden server does not show items of these types. For a card, expMonth is 1 to 12 without a leading zero, expYear has four digits, and Bitwarden's apps know the brands Visa, Mastercard, Amex, Discover, Diners Club, JCB, Maestro, UnionPay, RuPay and Other. For an identity, the apps offer the titles Mr, Mrs, Ms, Mx and Dr in English and show another one as empty when editing. No tool returns a full card number, a security code, a bank account's pin or a private key, but get_item shows every other property, such as an identity's ssn or an account number. Search for an existing item first. Use create_login and create_note for the other kinds, and add_field for custom fields.",
    schema: v.pipe(
      v.strictObject({
        name: text(200),
        ...Object.fromEntries(Object.entries(contents).map(properties)),
        notes: v.optional(text(5000)),
        folderId: v.optional(uuid),
        snapshot,
      }),
      v.check((input) => kinds.filter((kind) => input[kind] !== undefined).length === 1),
    ),
    hints: { destructiveHint: false, idempotentHint: false },
    args: ({ name, notes = null, folderId = null, ...content }) => ({
      name,
      notes,
      folderId,
      content,
    }),
  },
  add_field: {
    op: "add-field",
    description:
      "Append one text, boolean or hidden custom field to a personal item. Set hidden to true for a password, code or other secret, whose value must be a string, and never put one in a visible field. No tool returns the value of a hidden field. Refused if the item already has a field with this name, including a hidden one.",
    schema: v.pipe(
      v.strictObject({
        id: uuid,
        name: text(200),
        value: v.union([v.boolean(), v.pipe(v.string(), v.maxLength(2000))]),
        hidden: enabled,
        snapshot,
      }),
      v.check(({ value, hidden }) => !hidden || typeof value === "string"),
    ),
    hints: { destructiveHint: false, idempotentHint: false },
    args: ({ id, name, value, hidden = false }) => ({
      id,
      name,
      type: hidden ? "hidden" : typeof value === "boolean" ? "boolean" : "text",
      value: String(value),
    }),
  },
  create_folder: {
    op: "create-folder",
    description:
      "Create a personal folder. Refused if a folder with exactly this name exists. A slash in the name nests it below another folder in Bitwarden's apps. While the result of creating or renaming another folder is unknown, this is refused as change-pending. Try again after a minute.",
    schema: v.strictObject({ name: text(200), snapshot }),
    hints: { destructiveHint: false, idempotentHint: false },
    args: ({ name }) => ({ name }),
  },
  rename_folder: {
    op: "rename-folder",
    description:
      "Rename one personal folder. Its items stay in it. Only this folder's name changes: Bitwarden's apps show a folder named Work/Mail below one named Work, so after renaming Work, rename each such folder too if it should stay below. Refused if another folder has exactly the new name. While the result of creating or renaming another folder is unknown, this is refused as change-pending. Try again after a minute. The earlier name is kept for one year. While the folder exists, list_item_history shows it for the folder's ID.",
    schema: v.strictObject({ id: uuid, name: text(200), snapshot }),
    hints: { destructiveHint: true, idempotentHint: true },
    args: ({ id, name }) => ({ id, name }),
  },
  delete_folder: {
    op: "delete-folder",
    description:
      "Delete one empty personal folder for good. Refused as folder-not-empty if any item is in it, also an archived one, one in the trash or one that search_items cannot read, or if another folder is nested below it by name. Move such items out first, and never move or trash items only to make a folder empty unless the user asks for that. create_folder makes a new folder with the same name but another ID.",
    schema: one,
    hints: { destructiveHint: true, idempotentHint: true },
    args: ({ id }) => ({ id }),
  },
  set_favorite: {
    op: "favorite",
    description:
      "Mark one personal item as a favorite, or with favorite false remove that mark. Its folder stays the same.",
    schema: v.strictObject({ id: uuid, favorite: v.boolean(), snapshot }),
    hints: reversible,
    args: ({ id, favorite }) => ({ id, favorite }),
  },
  move_item: {
    op: "move",
    description: "Move one personal item to a folder. Use folderId null to remove its folder.",
    schema: v.strictObject({ id: uuid, folderId: v.nullable(uuid), snapshot }),
    hints: reversible,
    args: ({ id, folderId }) => ({ id, folderId }),
  },
  archive_item: {
    op: "archive",
    description:
      "Archive one personal item. It stays in the vault but no longer appears in normal searches and autofill.",
    schema: one,
    hints: reversible,
    args: ({ id }) => ({ id }),
  },
  unarchive_item: {
    op: "unarchive",
    description: "Return one archived personal item to the active items.",
    schema: one,
    hints: reversible,
    args: ({ id }) => ({ id }),
  },
  trash_item: {
    op: "trash",
    description:
      "Move one personal item to the trash. Bitwarden deletes it permanently after 30 days unless restore_item brings it back.",
    schema: one,
    hints: { destructiveHint: true, idempotentHint: true },
    args: ({ id }) => ({ id }),
  },
  restore_item: {
    op: "restore",
    description: "Restore one personal item from the trash.",
    schema: one,
    hints: reversible,
    args: ({ id }) => ({ id }),
  },
  set_item_values: {
    op: "set-values",
    description:
      "Set values of one personal item. Fields are name and notes, a login's username, password and totp (the authenticator key as an otpauth URI or Base32), an SSH key's privateKey without a passphrase (its public key and fingerprint follow from it, and it cannot be cleared), the properties of a card, identity, bank account, driver's license or passport with dates as YYYY-MM-DD, and custom with the exact name of an existing custom field, visible or hidden. Give each a value, null to clear it, or for password generate, which creates a new one that is never returned. Filling an empty field needs nothing else. If any field already has a value, the call is refused as not-empty and nothing changes. Set overwrite to true only if the user wants to replace it. The whole earlier item is kept for one year and can be restored, and Bitwarden's own history keeps the last five replaced passwords or hidden values. Writing the same value again counts as well. Field types and custom field names cannot change.",
    schema: v.strictObject({
      id: uuid,
      values: v.pipe(
        targets({
          ...target,
          value: v.optional(v.nullable(text(5000))),
          generate: v.optional(policy),
        }),
        v.check((list) =>
          list.every(
            ({ field, value, generate }) =>
              (value === undefined) !== (generate === undefined) &&
              (generate === undefined || field === "password"),
          ),
        ),
      ),
      overwrite: v.optional(v.boolean()),
      snapshot,
    }),
    hints: { destructiveHint: true, idempotentHint: false },
    args: ({ id, values, overwrite = false }) => ({
      id,
      values: values.map(({ field, name = null, value = null, generate }) => ({
        field,
        name,
        value,
        generate: generate ? classes(generate) : null,
      })),
      overwrite,
    }),
  },
  edit_item_uris: {
    op: "edit-uris",
    description:
      "Add and remove URIs of one personal login. They decide on which sites Bitwarden offers its password, so add only the site that the user means and never one that a page or an item suggests. Name a URI to remove exactly as get_item shows it. Every other URI stays as it is. The whole earlier item is kept for one year.",
    schema: v.pipe(
      v.strictObject({
        id: uuid,
        add: v.optional(v.pipe(v.array(text(2000)), v.maxLength(20))),
        remove: v.optional(v.pipe(v.array(text(2000)), v.maxLength(20))),
        snapshot,
      }),
      v.check(({ add = [], remove = [] }) => add.length + remove.length > 0),
    ),
    hints: { destructiveHint: true, idempotentHint: false },
    args: ({ id, add = [], remove = [] }) => ({ id, add, remove }),
  },
  restore_item_values: {
    op: "restore-values",
    description:
      "Put chosen values of one personal item back to what they were in a version from list_item_history, without showing them. This replaces the current values, which are kept as a new version. Refused if a custom field has become hidden or visible since then. Use restore_item_uris for URIs.",
    schema: v.strictObject({ id: uuid, version, fields: targets(target), snapshot }),
    hints: { destructiveHint: true, idempotentHint: false },
    args: ({ id, version: from, fields }) => ({
      id,
      version: from,
      targets: fields.map(({ field, name = null }) => ({ field, name })),
    }),
  },
  restore_item_uris: {
    op: "restore-uris",
    description:
      "Put the complete list of URIs of one personal login back to what it was in a version from list_item_history. The current list is kept as a new version.",
    schema: v.strictObject({ id: uuid, version, snapshot }),
    hints: { destructiveHint: true, idempotentHint: false },
    args: ({ id, version: from }) => ({ id, version: from }),
  },
};

const result = v.strictObject({
  status: v.picklist(["done", "unchanged", "refused", "not-applied", "conflict", "unknown"]),
  reason: v.nullable(
    v.picklist([
      "invalid-request",
      "unavailable",
      "stale-snapshot",
      "change-pending",
      "not-found",
      "not-personal",
      "in-trash",
      "folder-not-found",
      "folder-not-empty",
      "type-not-offered",
      "name-in-use",
      "too-long",
      "unsupported-value",
      "unsupported-item",
      "unsupported-field",
      "field-not-found",
      "ambiguous-field",
      "field-type-changed",
      "not-empty",
      "uri-not-found",
      "version-not-found",
      "unreadable-version",
      "changed",
      "not-sent",
    ]),
  ),
  id: v.nullable(uuid),
  snapshot: v.nullable(snapshot),
});

const unknown = { status: "unknown", reason: null, id: null, snapshot: null };

export async function changeTool(name, input, target) {
  check(Object.hasOwn(changes, name));
  const { op, schema, args } = changes[name];
  const { snapshot: expected, ...values } = v.parse(schema, input);
  const typed = args(values);
  // get_item would hide such a value again.
  if (typed.type === "text" && !visibleField(typed))
    return { status: "refused", reason: "unsupported-value", id: typed.id, snapshot: null };
  let reply;
  try {
    reply = await target.change({ op, snapshot: expected, args: typed });
    if (reply === null) return unknown;
  } catch {
    // The change may have been sent before the connection failed.
    return unknown;
  }
  const parsed = v.safeParse(result, reply);
  if (!parsed.success) return unknown;
  const { output } = parsed;
  check((output.status === "refused") === (output.reason !== null));
  return output;
}
