// What a browser host may ask Vault on behalf of one managed Pateat.
// The host keeps the session from its own launch record. The guest supplies
// only the body, which never selects an account, an enrollment or a launch.
import { connectionId, generation } from "../ticket.mjs";
import { check, exact, unavailable } from "../wire.mjs";
import { exchangeManaged, finishScan, nextPage, startScan, usernamesManaged } from "./managed.mjs";

// Pateat cancels a read after this time as well.
const scanLimitMs = 15_000;
// Each launch has one open scan at most. This only bounds Vault's memory.
const maxScans = 8;
// Unanswered requests of one launch. A login needs few at once.
const maxRequests = 4;
// What the body of a request can name.
export const hostOperations = ["scan", "page", "finish", "exchange", "usernames"];

function pinned(session) {
  exact(session, ["launchId", "userId", "keyGeneration"]);
  const { launchId, ...account } = structuredClone(session);
  generation(launchId);
  return { launchId, session: { connectionId, ...account } };
}

/** `deps` has the store, the account and the function that opens items. */
export function createHost(deps) {
  /** The unfinished scan of each launch. Its pages stay in memory only. */
  const scans = new Map();
  /** Every scan that is open or still works, also if its launch has closed it. */
  const held = new Set();
  const requests = new Map();

  // `place` can name work that goes on after the answer. It keeps its place.
  async function counted(launchId, run) {
    const count = requests.get(launchId) ?? 0;
    check(count < maxRequests, "too many requests of one launch");
    requests.set(launchId, count + 1);
    const leave = () => {
      const left = requests.get(launchId) - 1;
      if (left) requests.set(launchId, left);
      else requests.delete(launchId);
    };
    const place = { work: null };
    try {
      return await run(place);
    } finally {
      if (place.work) place.work.then(leave, leave);
      else leave();
    }
  }

  async function scan(launchId, session, previous, place) {
    scans.get(launchId)?.close();
    check(held.size < maxScans, "too many scans");
    const { promise: ended, reject } = Promise.withResolvers();
    // A scan that was opened has no reader left to take this failure.
    ended.catch(() => {});
    const entry = { id: crypto.randomUUID(), content: null, works: true };
    const timer = setTimeout(() => entry.close("scan took too long"), scanLimitMs);
    entry.close = (reason = "scan closed") => {
      clearTimeout(timer);
      if (scans.get(launchId) === entry) scans.delete(launchId);
      entry.content = null;
      if (!entry.works) held.delete(entry);
      reject(unavailable(reason));
    };
    scans.set(launchId, entry);
    held.add(entry);
    const open = () => scans.get(launchId) === entry;
    const settled = () => {
      entry.works = false;
      if (!open()) held.delete(entry);
    };
    place.work = startScan(deps, session, previous, open);
    place.work.then(settled, settled);
    try {
      const content = await Promise.race([place.work, ended]);
      check(open());
      if (content.pages) {
        entry.content = content;
        return { kind: "scan", scan: entry.id };
      }
      entry.close();
      return { kind: "unchanged", revision: content.revision };
    } catch (error) {
      entry.close();
      throw error;
    }
  }

  // Every failure ends the scan, and so does its last request.
  function step(launchId, id, run, last = false) {
    generation(id);
    const entry = scans.get(launchId);
    check(entry?.id === id && entry.content, "no such scan");
    let done = false;
    try {
      const answer = run(entry.content);
      done = !last;
      return answer;
    } finally {
      if (!done) entry.close();
    }
  }

  const operations = {
    scan: [["previous"], (id, session, { previous }, place) => scan(id, session, previous, place)],
    page: [
      ["scan", "raw"],
      (id, _, { scan: name, raw }) => ({
        reply: step(id, name, (content) => nextPage(deps, content, raw)),
      }),
    ],
    finish: [
      ["scan"],
      (id, _, { scan: name }) => ({
        revision: step(id, name, (content) => finishScan(deps, content), true),
      }),
    ],
    exchange: [
      ["previous", "raw", "assertion"],
      async (_, session, { previous, raw, assertion }) => ({
        reply: await exchangeManaged(deps, session, previous, raw, assertion ?? undefined),
      }),
    ],
    usernames: [
      ["previous", "raws"],
      async (_, session, { previous, raws }) => ({
        replies: await usernamesManaged(deps, session, previous, raws),
      }),
    ],
  };

  return {
    /** The enrolled account a new launch pins, or null when none is usable. */
    async session() {
      const { id, phase, value } = await deps.store.load();
      if (phase !== "active" || !value.enrollment) return null;
      const { metadata, profile } = value.enrollment;
      const { kind, region, baseUrl } = profile.environment;
      return {
        userId: metadata.userId,
        keyGeneration: id,
        ...(kind === "cloud" ? { region } : { server: baseUrl }),
      };
    },
    async request(session, body) {
      const { launchId, session: account } = pinned(session);
      check(body && typeof body === "object" && typeof body.op === "string");
      check(Object.hasOwn(operations, body.op));
      const [keys, run] = operations[body.op];
      exact(body, ["op", ...keys]);
      return await counted(launchId, (place) => run(launchId, account, body, place));
    },
    /** Closes the scan of a launch that ended. The host accepts no more of its requests. */
    end(launchId) {
      scans.get(launchId)?.close();
    },
  };
}
