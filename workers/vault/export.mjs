// Hands the saved history to the one Worker that replaces the present three, in
// pages ordered by ID. An empty page is the last one. The old items stay
// encrypted with the account key. What no longer opens is null, so that the
// receiver can count and name it. Rows change and go away while changes are
// made here, so each copy starts from the beginning and replaces the one before.
// docs/management.md has the whole procedure.
import { log } from "../log.mjs";
import { generation } from "../ticket.mjs";

function position(after) {
  if (after === null) return "";
  generation(after);
  return after;
}

async function noteOf(notes, { note, ...version }) {
  const { userId, itemId, record } = version;
  if (record === null) return null;
  try {
    const { op, base, written, source } = await notes.open({ ...version, note }, userId, itemId);
    return { op, base, written, source };
  } catch (error) {
    log("note of a kept version not exported", { error });
    return null;
  }
}

export async function exportVersions({ source, notes }, after) {
  const rows = await source.exportVersions(position(after));
  return await Promise.all(rows.map(async (row) => ({ ...row, note: await noteOf(notes, row) })));
}

export async function exportChanges(receipts, after) {
  return await receipts.export(position(after));
}
