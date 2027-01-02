// Takes over the saved history of the three Workers that this one replaced. Only
// they can open their rows, so `recludat-vault` hands them out in pages ordered by
// ID. This file, its bindings and its entry in `kv` go before that Worker does.
// docs/management.md has the whole procedure.
import { contentOf, digestOf } from "../cipher.mjs";
import { timed } from "../log.mjs";
import { check, unavailable } from "../wire.mjs";

// Holds how far the copy is, or `true` once nothing is left to do.
const entry = "former-history";
const patience = 20_000;

// Without a limit, a Worker that never answers would hold up every later copy.
async function answerOf(call) {
  let timer;
  const late = new Promise((_, reject) => {
    timer = setTimeout(() => reject(unavailable("no answer in time")), patience);
  });
  try {
    return await Promise.race([call, late]);
  } finally {
    clearTimeout(timer);
  }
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

/** The owner has deleted the saved history, so nothing of it may come back. */
export function giveUp(storage) {
  storage.kv.put(entry, true);
}

/**
 * Copies what is not here yet. Each page is stored together with the position, so
 * that the next call continues after a failure. Only a copy without an unreadable
 * row is the last one. Resolves to the numbers of rows, or null if nothing was to be
 * done. `open` connects to the former Worker.
 */
export function takeOver({ storage, versions, receipts, open }) {
  const { kv } = storage;
  if (kv.get(entry) === true) return null;
  const start = { after: null, found: 0, unreadable: 0, complete: false };
  const state = kv.get(entry) ?? { versions: start, changes: start };

  async function copy(kind, read, seal, store) {
    while (!state[kind].complete) {
      const { after, found, unreadable } = state[kind];
      const page = await answerOf(read(after));
      const sealed = (await Promise.all(page.map(seal))).filter(Boolean);
      state[kind] = {
        after: page.at(-1)?.id ?? after,
        found: found + page.length,
        unreadable: unreadable + page.length - sealed.length,
        complete: page.length === 0,
      };
      storage.transactionSync(() => {
        check(kv.get(entry) !== true, "history deleted");
        for (const row of sealed) store.adopt(row);
        kv.put(entry, state);
      });
    }
  }
  const run = async () => {
    using former = await answerOf(open());
    const version = async (row) => {
      const value = await versionOf(row);
      return value && (await versions.seal(value));
    };
    await copy("versions", (after) => former.versions(after), version, versions);
    const change = ({ id, userId: user, sentAt: sent, value }) =>
      value && receipts.seal({ id, user, sent, value });
    await copy("changes", (after) => former.changes(after), change, receipts);
    const expected = await answerOf(former.counts());
    const unreadable = state.versions.unreadable + state.changes.unreadable;
    const same = ["versions", "changes"].every((kind) => state[kind].found === expected[kind]);
    storage.transactionSync(() => {
      check(kv.get(entry) !== true, "history deleted");
      // Otherwise the next call reads everything again. What is here stays.
      if (same && unreadable === 0) kv.put(entry, true);
      else kv.delete(entry);
    });
    check(same, "other number of rows");
    return { versions: state.versions.found, changes: state.changes.found, unreadable };
  };
  return timed("former history", {}, run, (numbers) => numbers);
}
