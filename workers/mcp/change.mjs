import * as v from "valibot";
import { check } from "../wire.mjs";
import { visibleField } from "./read.mjs";

const uuid = v.pipe(v.string(), v.regex(/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/));
const snapshot = v.pipe(v.string(), v.regex(/^[0-9a-f]{64}$/));
function text(max) {
  return v.pipe(v.string(), v.minLength(1), v.maxLength(max));
}
const enabled = v.optional(v.boolean());
const one = v.strictObject({ id: uuid, snapshot });
const reversible = { destructiveHint: false, idempotentHint: true };

// Each operation is a separate tool, so that a client can ask about or
// disable each of them on its own. There is no generic update, and no tool
// accepts a password or deletes anything permanently.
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
      password: v.optional(
        v.strictObject({
          length: v.optional(v.pipe(v.number(), v.integer(), v.minValue(8), v.maxValue(128))),
          uppercase: enabled,
          lowercase: enabled,
          digits: enabled,
          symbols: enabled,
        }),
      ),
      snapshot,
    }),
    hints: { destructiveHint: false, idempotentHint: false },
    args({ name, username = null, uris = [], notes = null, folderId = null, password = {} }) {
      const {
        length = 20,
        uppercase = true,
        lowercase = true,
        digits = true,
        symbols = true,
      } = password;
      return {
        name,
        username,
        uris,
        notes,
        folderId,
        password: { length, uppercase, lowercase, digits, symbols },
      };
    },
  },
  add_field: {
    op: "add-field",
    description:
      "Append one visible text or boolean custom field to a personal item. Refused if the item already has a field with this name, including a hidden one. Never put a password, code or other secret in it.",
    schema: v.strictObject({
      id: uuid,
      name: text(200),
      value: v.union([v.boolean(), v.pipe(v.string(), v.maxLength(2000))]),
      snapshot,
    }),
    hints: { destructiveHint: false, idempotentHint: false },
    args: ({ id, name, value }) => ({
      id,
      name,
      type: typeof value === "boolean" ? "boolean" : "text",
      value: String(value),
    }),
  },
  create_folder: {
    op: "create-folder",
    description:
      "Create a personal folder. Refused if a folder with exactly this name exists. A slash in the name nests it below another folder in Bitwarden's apps.",
    schema: v.strictObject({ name: text(200), snapshot }),
    hints: { destructiveHint: false, idempotentHint: false },
    args: ({ name }) => ({ name }),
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
      "name-in-use",
      "too-long",
      "unsupported-value",
      "unsupported-item",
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
  if (op === "add-field" && !visibleField(typed))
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
