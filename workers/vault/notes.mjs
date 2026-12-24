// What a kept version is, written by Vault and stored by Sync next to the
// encrypted item. Sync can neither read nor change it. The digest ties the
// note to the exact item, so Sync cannot present another one in its place.
import { digestOf, contentOf } from "../cipher.mjs";
import { protect, unprotect } from "../protection.mjs";
import { check, exact } from "../wire.mjs";

function purpose(versionId, userId, itemId) {
  return JSON.stringify(["version-note-v1", versionId, userId, itemId]);
}

export class Notes {
  #key;
  constructor(key) {
    this.#key = key;
  }
  /** `op` is the operation, `base` the digest of the item, `written` its targets. */
  async seal({ versionId, userId, itemId, op, base, written, source = null }) {
    const note = { op, base, written, source };
    return await protect(this.#key, "vault", purpose(versionId, userId, itemId), note);
  }
  async open(version, userId, itemId) {
    const { id, savedAt, record, note: sealed } = version;
    const note = await unprotect(this.#key, "vault", purpose(id, userId, itemId), sealed);
    exact(note, ["op", "base", "written", "source"]);
    const item = JSON.parse(record);
    check(item.id.toLowerCase() === itemId && !item.organizationId);
    check((await digestOf(contentOf(item))) === note.base);
    check(Number.isSafeInteger(savedAt));
    return { id, savedAt, item, ...note };
  }
}
