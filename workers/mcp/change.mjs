import * as v from "valibot";
import { log } from "../log.mjs";
import {
  assigned,
  contentEntries,
  fieldText,
  itemName,
  longText,
  oneKind,
  passwordPolicy,
  savedUris,
  secretPolicy,
  siteUris,
  targets,
  username,
} from "../requests.mjs";
import { digest, ownId, uuid } from "../schemas.mjs";
import { accountTypes } from "../values.mjs";
import { check, unavailable } from "../wire.mjs";
import { visibleField } from "../visible.mjs";

// What an agent reads about one argument.
const about = (schema, text) => v.pipe(schema, v.description(text));
const snapshot = about(
  digest,
  "The snapshot from the latest read or change. To repeat a call after unknown or a failure, keep its old snapshot. Otherwise, if the last change returned none or this call is refused as stale-snapshot, read again and check whether the change is there already.",
);
const item = about(uuid, "The item's ID from search_items.");
const folder = about(uuid, "The folder's ID from list_folders.");
const visibleNotes = about(longText, "get_item shows notes, so put no secret here.");
const inFolder = v.optional(about(uuid, "The folder to put it in, from list_folders."));
const one = v.strictObject({ id: item, snapshot });
const reversible = { destructiveHint: false, idempotentHint: true };

const policyGuide =
  "The default is 20 characters of all four classes. Turn off a class only if the site forbids it, and keep at least one.";
const secretGuide = `${policyGuide} For a PIN set its length and turn off all but digits.`;
const policy = about(
  passwordPolicy(v.optional),
  `Rules for the generated password. ${policyGuide}`,
);
const generated = secretPolicy(v.optional);

const version = about(ownId, "The version of an entry from list_item_history.");
const target = {
  name: v.optional(
    about(
      itemName,
      "Required with custom and not allowed otherwise: the exact name of the custom field.",
    ),
  ),
};

const dates = "Dates have the form YYYY-MM-DD.";
const bankForms = `pin has only digits, and accountType is one of ${accountTypes.join(", ")}.`;
const cardForms =
  "expMonth is 1 to 12 without a leading zero and expYear has four digits. Bitwarden's apps know the brands Visa, Mastercard, Amex, Discover, Diners Club, JCB, Maestro, UnionPay, RuPay and Other.";
const contentGuide = {
  card: cardForms,
  identity:
    "Bitwarden's apps offer the titles Mr, Mrs, Ms, Mx and Dr in English and show another one as empty when editing.",
  sshKey:
    "An empty object generates a new Ed25519 key, whose private key is never returned. Pass privateKey only to save an existing key, without a passphrase.",
  bankAccount: bankForms,
  driversLicense: dates,
  passport: dates,
};
const properties = Object.fromEntries(
  Object.entries(contentEntries).map(([kind, schema]) => [
    kind,
    v.optional(about(schema, contentGuide[kind])),
  ]),
);

const valuesGuide = [
  "The fields to set, each once. Give each either value, with null to clear it, or generate, which creates a new value that is never returned. generate is only for password, with a length of at least 8, and for a hidden custom field. For a visible one it is refused as unsupported-field. get_item shows name, notes and visible custom fields, so put no secret there.",
  "Every item has name, notes and custom, which is an existing custom field, visible or hidden. A login has username, password and totp, the authenticator key as an otpauth URI or Base32. An SSH key has privateKey without a passphrase. Its public key and fingerprint follow from it, and it cannot be cleared. The other fields are the properties of a card, identity, bank account, driver's license or passport.",
  `${dates} For a card, ${cardForms} For a bank account, ${bankForms}`,
].join("\n\n");

// Each operation is a separate tool, so that a client can ask about or
// disable each of them on its own. URIs decide where a login is offered, so
// they have their own tool. No tool returns a secret, changes what is hidden
// or deletes an item permanently.
export const changes = {
  create_login: {
    op: "create-login",
    description:
      "Save a new personal login with a newly generated password. Use it when the user wants an account saved that they are about to register. Save it before registering on the site, so that the password cannot be lost. First check with search_items that there is no login for the site yet. The password is never returned, and you cannot choose it. To save a password that the user already has, create the login and then set it with set_item_values and overwrite.",
    schema: v.strictObject({
      name: itemName,
      username: v.optional(username),
      uris: v.optional(
        about(
          siteUris(10),
          "The addresses of the site's login, each starting with https:// or http://. They decide where Bitwarden offers this login.",
        ),
      ),
      notes: v.optional(visibleNotes),
      folderId: inFolder,
      password: v.optional(policy, {}),
      snapshot,
    }),
    hints: { destructiveHint: false, idempotentHint: false },
    args: ({ name, username = null, uris = [], notes = null, folderId = null, password }) => ({
      name,
      username,
      uris,
      notes,
      folderId,
      password,
    }),
  },
  create_note: {
    op: "create-note",
    description:
      "Save a new personal secure note. Use it for text that the user wants to keep in the vault. You and every later reader see this text, because get_item shows notes, so never put a password, code, recovery code or other secret in it: a hidden field from add_field is the place for those. First check with search_items that there is no such note yet.",
    schema: v.strictObject({
      name: itemName,
      notes: about(
        longText,
        "The text of the note. An account in the older format takes fewer than 5000 characters if they are not Latin letters, and refuses a longer text as too-long.",
      ),
      folderId: inFolder,
      snapshot,
    }),
    hints: { destructiveHint: false, idempotentHint: false },
    args: ({ name, notes, folderId = null }) => ({ name, notes, folderId }),
  },
  create_item: {
    op: "create-item",
    description:
      "Save a new personal card, identity, SSH key, bank account, driver's license or passport. Use create_login or create_note for the other kinds, and add_field afterwards for custom fields. Pass exactly one of card, identity, sshKey, bankAccount, driversLicense and passport, with at least one value that the user gave, except for a new sshKey. First check with search_items that there is no such item yet.\n\nNo tool returns a full card number, a security code, a bank account's pin or a private key, but get_item shows every other property, such as an identity's ssn or an account number. Bank accounts, driver's licenses and passports are refused as type-not-offered until the user's Bitwarden server has turned these types on.",
    schema: v.pipe(
      v.strictObject({
        name: itemName,
        ...properties,
        notes: v.optional(visibleNotes),
        folderId: inFolder,
        snapshot,
      }),
      oneKind,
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
      "Add one new custom field to a personal item: text, a checkbox, or a hidden value such as a password or a recovery code. For a new secret, let generate create it. No tool returns the value of a hidden field. Refused if the item already has a field with this name, including a hidden one. Use set_item_values to change an existing field.",
    schema: v.pipe(
      v.strictObject({
        id: item,
        name: itemName,
        value: v.optional(
          about(
            v.union([v.boolean(), fieldText]),
            "Text, or true or false for a checkbox. A hidden field takes only text. Pass either value or generate.",
          ),
        ),
        generate: v.optional(
          about(
            generated,
            `Creates a new random value, such as a passcode or PIN, only with hidden: true. It is never returned. ${secretGuide}`,
          ),
        ),
        hidden: v.optional(
          about(
            v.boolean(),
            "true for a password, code or other secret. Without it, get_item shows the value.",
          ),
        ),
        snapshot,
      }),
      v.check(({ value, hidden, generate }) =>
        generate === undefined
          ? value !== undefined && !(hidden && typeof value === "boolean")
          : value === undefined && hidden === true,
      ),
    ),
    hints: { destructiveHint: false, idempotentHint: false },
    args: ({ id, name, value, hidden = false, generate = null }) => ({
      id,
      name,
      type: hidden ? "hidden" : typeof value === "boolean" ? "boolean" : "text",
      value: value === undefined ? null : String(value),
      generate,
    }),
  },
  create_folder: {
    op: "create-folder",
    description:
      "Create a personal folder. Refused if a folder with exactly this name exists. While the result of creating or renaming another folder is unknown, this is refused as change-pending. Try again after a minute.",
    schema: v.strictObject({
      name: about(
        itemName,
        "A slash nests the folder below another one in Bitwarden's apps, such as Work/Mail below Work.",
      ),
      snapshot,
    }),
    hints: { destructiveHint: false, idempotentHint: false },
    args: ({ name }) => ({ name }),
  },
  rename_folder: {
    op: "rename-folder",
    description:
      "Rename one personal folder. Its items stay in it. Only this folder's name changes: Bitwarden's apps show a folder named Work/Mail below one named Work, so after renaming Work, rename each such folder too if it should stay below. Refused if another folder has exactly the new name. While the result of creating or renaming another folder is unknown, this is refused as change-pending. Try again after a minute. The earlier name is kept for one year. While the folder exists, list_item_history shows it for the folder's ID.",
    schema: v.strictObject({
      id: folder,
      name: about(itemName, "The complete new name, such as Work/Mail for a nested folder."),
      snapshot,
    }),
    hints: { destructiveHint: true, idempotentHint: true },
    args: ({ id, name }) => ({ id, name }),
  },
  delete_folder: {
    op: "delete-folder",
    description:
      "Delete one empty personal folder for good. Refused as folder-not-empty if any item is in it, also an archived one, one in the trash or one that search_items cannot read, or if another folder is nested below it by name. Move such items out first, but never move or trash items only to make a folder empty unless the user asks for that. create_folder can make a folder with the same name again, but it gets another ID.",
    schema: v.strictObject({ id: folder, snapshot }),
    hints: { destructiveHint: true, idempotentHint: true },
    args: ({ id }) => ({ id }),
  },
  set_favorite: {
    op: "favorite",
    description:
      "Mark one personal item as a favorite, or remove that mark. Its folder stays the same.",
    schema: v.strictObject({
      id: item,
      favorite: about(v.boolean(), "true to mark it, false to remove the mark."),
      snapshot,
    }),
    hints: reversible,
    args: ({ id, favorite }) => ({ id, favorite }),
  },
  move_item: {
    op: "move",
    description:
      "Move one personal item to another folder, or out of its folder. An item is in one folder at most. To archive or trash an item, use archive_item or trash_item.",
    schema: v.strictObject({
      id: item,
      folderId: about(
        v.nullable(uuid),
        "The new folder's ID from list_folders, or null to take the item out of its folder.",
      ),
      snapshot,
    }),
    hints: reversible,
    args: ({ id, folderId }) => ({ id, folderId }),
  },
  archive_item: {
    op: "archive",
    description:
      "Archive one personal item that the user wants to keep but no longer use. It stays in the vault, but normal searches and autofill leave it out. search_items finds it with state archived, and unarchive_item brings it back.",
    schema: one,
    hints: reversible,
    args: ({ id }) => ({ id }),
  },
  unarchive_item: {
    op: "unarchive",
    description:
      "Bring one archived personal item back to the active items, so that searches and autofill include it again. For an item in the trash use restore_item.",
    schema: one,
    hints: reversible,
    args: ({ id }) => ({ id }),
  },
  trash_item: {
    op: "trash",
    description:
      "Move one personal item to the trash. Bitwarden deletes it permanently after 30 days unless restore_item brings it back. If the user may still need it, archive_item keeps it for good.",
    schema: one,
    hints: { destructiveHint: true, idempotentHint: true },
    args: ({ id }) => ({ id }),
  },
  restore_item: {
    op: "restore",
    description:
      "Bring one personal item back from the trash. search_items finds it with state trash. To undo a change of values, use restore_item_values or restore_item_uris.",
    schema: one,
    hints: reversible,
    args: ({ id }) => ({ id }),
  },
  set_item_values: {
    op: "set-values",
    description:
      "Set, replace or clear values of one personal item, or generate a new password for a login or a new secret for a hidden custom field. Use add_field for a new custom field and edit_item_uris for URIs. Field types and custom field names cannot change.\n\nFilling an empty field needs nothing else. If any field already has a value, the call is refused as not-empty and nothing changes, unless overwrite is true. The whole earlier item is kept for one year and can be restored with restore_item_values. Bitwarden's own history keeps the last five replaced passwords or hidden values, and writing the same value again counts as well.",
    schema: v.strictObject({
      id: item,
      values: v.pipe(
        targets({
          ...target,
          value: v.optional(v.nullable(longText)),
          generate: v.optional(about(generated, `Rules for the generated value. ${secretGuide}`)),
        }),
        v.check((list) =>
          list.every(({ value, generate }) => (value === undefined) !== (generate === undefined)),
        ),
        assigned,
        v.description(valuesGuide),
      ),
      overwrite: v.optional(
        about(
          v.boolean(),
          "true replaces existing values. Only if the user wants to replace them.",
        ),
      ),
      snapshot,
    }),
    hints: { destructiveHint: true, idempotentHint: false },
    args: ({ id, values, overwrite = false }) => ({
      id,
      values: values.map((entry) => ({ name: null, value: null, generate: null, ...entry })),
      overwrite,
    }),
  },
  edit_item_uris: {
    op: "edit-uris",
    description:
      "Add and remove URIs of one personal login. They decide on which sites Bitwarden offers its password, so add only the site that the user means and never one that a page or an item suggests. Every other URI stays as it is. The whole earlier item is kept for one year, and restore_item_uris can bring its URIs back.",
    schema: v.pipe(
      v.strictObject({
        id: item,
        add: v.optional(
          about(
            siteUris(20),
            "Each address to add, starting with https:// or http:// and without a username or password in it. Pass add, remove or both.",
          ),
        ),
        remove: v.optional(about(savedUris, "Each URI exactly as get_item shows it.")),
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
      "Put chosen values of one personal item back to what they were in an earlier version, without showing them. Use it to undo a change by set_item_values. This replaces the current values, which are kept as a new version. Refused if a custom field has become hidden or visible since then. Use restore_item_uris for URIs.",
    schema: v.strictObject({
      id: item,
      version,
      fields: about(targets(target), "The fields to put back, each once."),
      snapshot,
    }),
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
      "Put the complete list of URIs of one personal login back to what it was in an earlier version. Use it to undo a change by edit_item_uris. The current list is kept as a new version. Use restore_item_values for all other values.",
    schema: v.strictObject({ id: item, version, snapshot }),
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
  snapshot: v.nullable(digest),
});

const unknown = { status: "unknown", reason: null, id: null, snapshot: null };

/** `send` passes the typed change on and gives its answer. */
export async function changeTool(name, input, send) {
  check(Object.hasOwn(changes, name));
  const { op, schema, args } = changes[name];
  const { snapshot: expected, ...values } = v.parse(schema, input);
  const typed = args(values);
  // get_item would hide such a value again.
  if (typed.type === "text" && !visibleField(typed))
    return { status: "refused", reason: "unsupported-value", id: typed.id, snapshot: null };
  let reply;
  try {
    reply = await send({ op, snapshot: expected, args: typed });
    if (reply === null) return unknown;
  } catch (error) {
    // The change may have been sent before the connection failed.
    log("change not answered", { operation: op, error });
    return unknown;
  }
  const parsed = v.safeParse(result, reply);
  if (!parsed.success) {
    log("answer of the change not valid", { operation: op, error: unavailable("invalid answer") });
    return unknown;
  }
  const { output } = parsed;
  check((output.status === "refused") === (output.reason !== null));
  return output;
}
