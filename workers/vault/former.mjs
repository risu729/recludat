// Takes over the saved history of the three Workers that this one replaced. Only
// they can open their rows, so `recludat-vault` hands them out in pages ordered by
// ID. This file, its bindings and its mark go before that Worker does.
// docs/management.md has the whole procedure.
import { contentOf, digestOf } from "../cipher.mjs";
import { timed } from "../log.mjs";
import { check } from "../wire.mjs";

const mark = "former-history";

async function* rows(read) {
  for (let page = await read(null); page.length > 0; page = await read(page.at(-1).id)) yield* page;
}

// A row that the former Workers could not open has null in place of its value.
async function versionOf({ record, note, ...row }) {
  if (record === null || note === null) return null;
  const { base, op, written, source } = note;
  const item = JSON.parse(record);
  // The note names the item that it belongs to.
  if ((await digestOf(contentOf(item))) !== base) return null;
  return { ...row, item, op, written, source };
}

/**
 * Copies what is not here yet, once. A failure leaves the rows so far, and the next
 * call continues. Resolves to the numbers of copied rows, or null if nothing was to
 * be done. `open` connects to the former Worker.
 */
export function takeOver({ storage, versions, receipts, open }) {
  if (storage.kv.get(mark)) return null;
  const copy = async () => {
    const former = await open();
    const found = { versions: 0, changes: 0 };
    const unreadable = { versions: 0, changes: 0 };
    for await (const row of rows((after) => former.versions(after))) {
      found.versions += 1;
      const version = await versionOf(row);
      if (version) await versions.adopt(version);
      else unreadable.versions += 1;
    }
    for await (const { id, userId, sentAt, value } of rows((after) => former.changes(after))) {
      found.changes += 1;
      if (value) receipts.adopt(await receipts.seal({ id, user: userId, sent: sentAt, value }));
      else unreadable.changes += 1;
    }
    const expected = await former.counts();
    check(expected.versions === found.versions, "other number of versions");
    check(expected.changes === found.changes, "other number of changes");
    storage.kv.put(mark, true);
    return { ...found, unreadable: unreadable.versions + unreadable.changes };
  };
  return timed("former history", {}, copy, (numbers) => numbers);
}
