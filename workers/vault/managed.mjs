// Private operations behind the browser host (host.mjs). The host
// supplies the user and enrollment from its own authority on every operation.
import { connectionId, generation } from "../ticket.mjs";
import { check, concealed, exact, fingerprint, identifier, sameStamp, stampOf } from "../wire.mjs";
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
import { readField } from "../provider.mjs";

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
    JSON.stringify(["catalog-v2", connectionId, account.userId, stamp, sourceId, record.digest]),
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
    } catch (error) {
      state = "closed";
      throw concealed(error);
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

// Return only what a running scan needs. The account's ciphertext and the
// parsed records go out of scope here, before any page waits for its reader.
async function collect(deps, session, previous) {
  const { control, record, stamp, unchanged, revision, listing } = await prepare(
    deps,
    session,
    previous,
    true,
  );
  const { digest, userId } = record;
  const confirm = async () => {
    check((await control.confirm(connectionId, stamp, digest)) === true);
  };
  if (unchanged) {
    await confirm();
    return { revision };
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
  control.release();
  return { revision, stamp, userId, confirm, pages };
}

export async function scanManaged(deps, session, previous, consume) {
  try {
    const { revision, pages, userId, stamp, confirm } = await collect(deps, session, previous);
    if (!pages) return { kind: "unchanged", revision };
    const catalog = await deliver(pages, userId, stamp, confirm, consume);
    return { kind: "catalog", revision, catalog };
  } catch (error) {
    throw concealed(error);
  }
}

export async function exchangeManaged(deps, session, previous, raw, assertion) {
  try {
    const { request } = parseRequest(raw, assertion);
    check(request.action.op !== "catalog" && previous !== null);
    check(request.connectionId === session.connectionId && request.userId === session.userId);
    sameStamp(request.stamp, previous);
    const { control, unchanged } = await prepare(deps, session, previous, false);
    check(unchanged, "vault changed");
    return await exchange(control, deps.openSnapshot, raw, assertion);
  } catch (error) {
    throw concealed(error);
  }
}

const username = "login.username";
const maxUsernames = 32;

// Admit only usernames of distinct items, each with its own request ID.
// No other field, code or assertion can use this path.
function usernameRequests(raws, session, previous) {
  check(Array.isArray(raws) && raws.length > 0 && raws.length <= maxUsernames);
  const requests = raws.map((raw) => parseRequest(raw).request);
  for (const { connectionId: connection, userId, stamp, action } of requests) {
    check(connection === session.connectionId && userId === session.userId);
    sameStamp(stamp, previous);
    check(action.op === "field" && action.slot === username && !action.code);
  }
  for (const ids of [requests.map(({ id }) => id), requests.map(({ action }) => action.item)])
    check(new Set(ids).size === ids.length);
  return requests;
}

// Pateat compares the usernames of the candidates for one page. Two reads of the
// account bracket the whole group. The second must find the same generation and
// content, or no username is released. The host may answer both from one provider
// read, which Sync then confirms.
export async function usernamesManaged(deps, session, previous, raws) {
  const replies = [];
  try {
    check(previous !== null);
    const requests = usernameRequests(raws, session, previous);
    const fresh = async () => {
      const { control, record, stamp, unchanged, revision } = await prepare(
        deps,
        session,
        previous,
        false,
      );
      check(unchanged, "vault changed");
      check((await control.confirm(connectionId, stamp, record.digest)) === true);
      return { record, stamp, revision };
    };
    const { record, stamp, revision } = await fresh();
    const selection = { op: "fields", items: requests.map(({ action }) => action.item) };
    const { provider } = await openVerified(
      deps.openSnapshot,
      record,
      record.ciphertext,
      selection,
    );
    try {
      check(provider.securityVersion === record.enrollment.metadata.securityVersion);
      let size = 0;
      for (const request of requests) {
        const { item } = request.action;
        const result = await readField(provider, item, username, false, Date.now());
        check(result.kind === "text");
        const reply = encodeReply(request, stamp, result);
        size += new TextEncoder().encode(reply).byteLength;
        check(size <= 2 * 1024 * 1024);
        replies.push(reply);
      }
    } finally {
      provider.close();
    }
    const end = await fresh();
    check(end.revision.content === revision.content, "vault changed");
    return replies;
  } catch (error) {
    replies.length = 0;
    throw concealed(error);
  }
}
