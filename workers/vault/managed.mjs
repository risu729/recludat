// Private operations for a future authenticated host. No Worker entrypoint
// accepts a session or exposes these functions. The host must supply the
// connection, user and enrollment from its own authority on every operation.
import { connectionId, generation } from "../ticket.mjs";
import { check, exact, fingerprint, identifier, sameStamp, stampOf } from "../wire.mjs";
import { freshAccount } from "./account.mjs";
import {
  catalogInput,
  catalogPages,
  encodeReply,
  exchange,
  openVerified,
  parseRequest,
  validateRecord,
} from "./operations.mjs";

async function prepare({ store, source, openSnapshot }, session, previous, catalog) {
  const account = structuredClone(session);
  exact(account, ["connectionId", "userId", "keyGeneration"]);
  check(account.connectionId === connectionId);
  identifier(account.userId);
  generation(account.keyGeneration);
  const held = structuredClone(previous);
  if (held !== null) {
    exact(held, ["keyGeneration", "snapshotId", "content"]);
    check(held.keyGeneration === account.keyGeneration);
    generation(held.snapshotId);
    check(typeof held.content === "string" && /^[a-f0-9]{64}$/u.test(held.content));
  }
  const { control, listing, sourceId } = await freshAccount(
    store,
    source,
    openSnapshot,
    account,
    catalog,
  );
  const record = control.current(connectionId);
  validateRecord(record, connectionId);
  const stamp = stampOf(record);
  // A comparison value, never a grant. The registered digest covers the
  // complete canonical input, including URI rules and records on later pages.
  const content = await fingerprint(
    JSON.stringify(["catalog-v1", connectionId, account.userId, stamp, sourceId, record.digest]),
  );
  const unchanged = held?.snapshotId === stamp.snapshotId;
  if (unchanged) check(held.content === content);
  return { record, control, listing, stamp, unchanged, revision: { ...stamp, content } };
}

// Keep only the bounded metadata pages during a single scan. The provider
// has already closed. No page may be replayed, skipped or used to read a
// selected value. A failed or interrupted scan yields no reusable revision.
async function deliver(pages, userId, stamp, confirm, consume) {
  let next = 0;
  let state = "ready";
  async function send(raw, assertion) {
    try {
      check(state === "ready");
      state = "reading";
      const { request } = parseRequest(raw, assertion);
      check(request.connectionId === connectionId && request.userId === userId);
      const page = pages[next];
      check(request.action.op === "catalog" && request.action.offset === page.offset);
      if (next > 0) sameStamp(request.stamp, stamp);
      const reply = encodeReply(request, stamp, page);
      await confirm();
      check(state === "reading");
      next++;
      state = next === pages.length ? "done" : "ready";
      return reply;
    } catch {
      state = "closed";
      throw new Error("unavailable");
    }
  }
  try {
    const catalog = await consume(send);
    check(state === "done");
    await confirm();
    check(state === "done");
    return catalog;
  } finally {
    state = "closed";
    pages.length = 0;
    confirm = null;
  }
}

export async function scanManaged(deps, session, previous, consume) {
  try {
    const { control, record, stamp, unchanged, revision, listing } = await prepare(
      deps,
      session,
      previous,
      true,
    );
    const confirm = async () => {
      check((await control.confirm(connectionId, stamp, record.digest)) === true);
    };
    if (unchanged) {
      await confirm();
      return { kind: "unchanged", revision };
    }
    // Changed accounts already went through complete admission in advance.
    // A cold reader of the same account opens the verified generation once.
    let batch = listing;
    if (!batch) {
      const { provider, data } = await openVerified(deps.openSnapshot, record, record.ciphertext);
      try {
        check(provider.securityVersion === record.enrollment.metadata.securityVersion);
        batch = catalogInput(provider, data);
      } finally {
        provider.close();
      }
    }
    const pages = await catalogPages(batch);
    const catalog = await deliver(pages, record.userId, stamp, confirm, consume);
    return { kind: "catalog", revision, catalog };
  } catch {
    throw new Error("unavailable");
  }
}

export async function exchangeManaged(deps, session, previous, raw, assertion) {
  try {
    const { request } = parseRequest(raw, assertion);
    check(request.action.op !== "catalog" && previous !== null);
    check(request.connectionId === session.connectionId && request.userId === session.userId);
    sameStamp(request.stamp, previous);
    const { control, unchanged } = await prepare(deps, session, previous, false);
    check(unchanged);
    return await exchange(control, deps.openSnapshot, raw, assertion);
  } catch {
    throw new Error("unavailable");
  }
}
