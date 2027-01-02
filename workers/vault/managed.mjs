// What managed Pateat asks for, behind the browser host (host.mjs). The host
// supplies the user and enrollment from its own authority on every operation.
import { openProvider, readField } from "../provider.mjs";
import { connectionId, generation } from "../ticket.mjs";
import { check, concealed, exact, fingerprint, identifier, sameStamp, stampOf } from "../wire.mjs";
import { reuseMs } from "./account.mjs";
import { catalogInput, catalogPages, encodeReply, exchange, parseRequest } from "./operations.mjs";

// A login asks for the account ten times or more, and each provider read took
// over a second. The owner therefore accepted that a browser may see the state of
// up to 5 seconds ago. A change made through Recludat, a newer read or a
// revocation ends that at once.
const recent = { maxAge: reuseMs };

// A comparison value, never a grant. The digest covers the complete canonical
// input, including URI rules and records on later pages.
async function revisionOf(state) {
  const stamp = stampOf(state);
  const { userId, digest } = state;
  const content = await fingerprint(
    JSON.stringify(["catalog-v3", connectionId, userId, stamp, digest]),
  );
  return { ...stamp, content };
}

// Gives `run` the account of this launch, and whether it is the one of `previous`.
async function withAccount({ account }, session, previous, run) {
  const pinned = structuredClone(session);
  exact(pinned, ["connectionId", "userId", "keyGeneration"]);
  check(pinned.connectionId === connectionId);
  identifier(pinned.userId);
  generation(pinned.keyGeneration);
  const held = structuredClone(previous);
  if (held !== null) {
    exact(held, ["keyGeneration", "snapshotId", "content"]);
    check(held.keyGeneration === pinned.keyGeneration);
    generation(held.snapshotId);
    check(typeof held.content === "string" && /^[a-f0-9]{64}$/u.test(held.content));
  }
  // Nothing is asked from the provider for a launch of another enrollment.
  await account.expect(pinned);
  return await account.use(async (state) => {
    check(state.keyGeneration === pinned.keyGeneration && state.userId === pinned.userId);
    const revision = await revisionOf(state);
    const unchanged = held?.snapshotId === revision.snapshotId;
    if (unchanged) check(held.content === revision.content);
    return await run(state, { unchanged, revision });
  }, recent);
}

/**
 * Starts a scan: its pages, or none if the catalog of `previous` still holds. Only
 * the pages stay. The account goes out of scope before anyone reads them. Nothing
 * is opened once `wanted` says no.
 */
export async function startScan(deps, session, previous, wanted = () => true) {
  try {
    return await withAccount(deps, session, previous, async (state, { unchanged, revision }) => {
      const { data, enrollment, userId, keyGeneration, snapshotId } = state;
      check(wanted(), "scan closed");
      // Pateat gets no catalog from an account with items of an unknown type.
      check(data.unavailableItems.length === 0, "unsupported items");
      let pages = null;
      if (!unchanged) {
        let batch = state.listing;
        if (!batch) {
          const provider = await openProvider(deps.openSnapshot, data, enrollment);
          try {
            batch = catalogInput(provider, data);
          } finally {
            provider.close();
          }
        }
        pages = await catalogPages(batch);
      }
      deps.account.confirm(state);
      return { revision, pages, state: { keyGeneration, snapshotId, userId }, next: 0 };
    });
  } catch (error) {
    throw concealed(error);
  }
}

/** The next page. None can be replayed, skipped or used to read a selected value. */
export function nextPage({ account }, scan, raw) {
  try {
    const { request } = parseRequest(raw);
    const { pages, next, state } = scan;
    check(request.connectionId === connectionId && request.userId === state.userId);
    const page = pages[next];
    check(request.action.op === "catalog" && request.action.offset === page.offset);
    if (next > 0) sameStamp(request.stamp, state);
    const reply = encodeReply(request, stampOf(state), page);
    account.confirm(state);
    scan.next++;
    return reply;
  } catch (error) {
    throw concealed(error);
  }
}

/** What names the catalog later, once every page has left. */
export function finishScan({ account }, { pages, next, state, revision }) {
  check(next === pages.length);
  account.confirm(state);
  return revision;
}

export async function exchangeManaged(deps, session, previous, raw, assertion) {
  try {
    const { request } = parseRequest(raw, assertion);
    check(request.action.op !== "catalog" && previous !== null);
    check(request.connectionId === session.connectionId && request.userId === session.userId);
    sameStamp(request.stamp, previous);
    return await withAccount(deps, session, previous, async (state, { unchanged }) => {
      check(unchanged, "vault changed");
      const { account, openSnapshot } = deps;
      const confirm = (read) => account.confirm(read);
      return await exchange({ state, confirm, openSnapshot }, raw, assertion);
    });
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

// Pateat compares the usernames of the candidates for one page.
async function readUsernames({ openSnapshot }, state, requests) {
  const selection = { op: "fields", items: requests.map(({ action }) => action.item) };
  const provider = await openProvider(openSnapshot, state.data, state.enrollment, selection);
  const replies = [];
  try {
    let size = 0;
    for (const request of requests) {
      const result = await readField(provider, request.action.item, username, false, Date.now());
      check(result.kind === "text");
      const reply = encodeReply(request, stampOf(state), result);
      size += new TextEncoder().encode(reply).byteLength;
      check(size <= 2 * 1024 * 1024);
      replies.push(reply);
    }
  } finally {
    provider.close();
  }
  return replies;
}

// Two reads of the account bracket the whole group. The second must find the same
// content, or no username is released. Both can be the same provider read.
export async function usernamesManaged(deps, session, previous, raws) {
  try {
    check(previous !== null);
    const requests = usernameRequests(raws, session, previous);
    const unchangedAccount = (run) =>
      withAccount(deps, session, previous, async (state, { unchanged }) => {
        check(unchanged, "vault changed");
        const result = await run(state);
        deps.account.confirm(state);
        return result;
      });
    const replies = await unchangedAccount((state) => readUsernames(deps, state, requests));
    await unchangedAccount(() => null);
    return replies;
  } catch (error) {
    throw concealed(error);
  }
}
