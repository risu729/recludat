// What a browser host may ask Vault on behalf of one managed Pateat.
// The host keeps the session from its own launch record. The guest supplies
// only the body, which never selects an account, an enrollment or a launch.
import { connectionId, generation } from "../ticket.mjs";
import { log } from "../log.mjs";
import { check, exact, fingerprint, unavailable } from "../wire.mjs";
import { exchangeManaged, scanManaged, usernamesManaged } from "./managed.mjs";

// Pateat cancels a read after this time as well.
const scanLimitMs = 15_000;
// Each launch holds one scan at most. This only bounds Vault's memory.
const maxScans = 8;
// Unanswered requests of one launch. A login needs few at once.
const maxRequests = 4;
// Reads of all launches and of management that wait or run. Scans that share a read
// count as one.
const maxTurns = 32;
// How long the browsers use a provider read again, from its start.
const reuseMs = 5000;
// A shorter wait for a turn is not worth a line in the log.
const longWaitMs = 1000;
// What the body of a request can name.
export const hostOperations = ["scan", "page", "finish", "exchange", "usernames"];

// Sync answers one provider read at a time and refuses the rest. Give the
// account's readers turns, so that two browsers do not fail each other. Requests
// with `together` only confirm what was read, so they run side by side. They go
// first: each scan has few of them, and its time runs meanwhile. A read with `next`
// goes before the other waiting ones.
export function createTurns() {
  const waiting = [];
  let count = 0;
  let together = 0;
  let alone = false;
  function next() {
    if (alone) return;
    for (const turn of waiting.filter((turn) => turn.together)) {
      waiting.splice(waiting.indexOf(turn), 1);
      together++;
      turn.start();
    }
    if (together > 0 || waiting.length === 0) return;
    alone = true;
    waiting.shift().start();
  }
  return async (run, options = {}) => {
    // With next, the turn that is about to end hands on its own place.
    check(options.next || count < maxTurns, "too many readers wait");
    // Both kinds of options leave only the running read ahead.
    const ahead = options.together || options.next ? Number(alone) : count;
    count++;
    const asked = Date.now();
    const { promise, resolve } = Promise.withResolvers();
    const turn = { together: options.together === true, start: resolve };
    if (options.next) waiting.unshift(turn);
    else waiting.push(turn);
    next();
    await promise;
    const ms = Date.now() - asked;
    if (ms >= longWaitMs) log("waited for a turn", { ahead, ms });
    try {
      return await run();
    } finally {
      count--;
      if (options.together) together--;
      else alone = false;
      next();
    }
  };
}

// The source of all browsers. A login asks for the account ten times or more, and
// each provider read took over a second. The owner therefore accepted that a
// browser may see the state of up to 5 seconds ago. Sync first confirms that its
// own state is still the one of that read, so a change made through Recludat, a
// newer read or a revocation ends the reuse at once. Only the ciphertext stays.
function reusing(source) {
  let kept = null;
  const drop = () => {
    clearTimeout(kept?.timer);
    kept = null;
  };
  async function current(id) {
    const read = kept;
    if (read?.id !== id) return undefined;
    const { answer, digest, until } = read;
    const { sourceId } = answer;
    const confirmed = await source.confirm(id, digest, sourceId).catch(() => null);
    // The time may have run out meanwhile.
    return confirmed === sourceId && Date.now() < until ? answer : undefined;
  }
  return {
    confirm: (...args) => source.confirm(...args),
    async pull(id, format) {
      const held = await current(id);
      if (held) return held;
      drop();
      // The provider may have fixed its answer as soon as it was asked.
      const until = Date.now() + reuseMs;
      const answer = await source.pull(id, format);
      // An old Sync names no state that it could confirm later.
      if (answer.sourceId !== undefined) {
        const digest = await fingerprint(answer.ciphertext);
        const timer = setTimeout(drop, Math.max(0, until - Date.now()));
        kept = { id, answer, digest, until, timer };
      }
      return answer;
    },
  };
}

// The source of scans that share one provider read. None of them gets an older
// state than from a read of its own, which could be a reused one as well.
function shared(source) {
  let read = null;
  return {
    source: {
      ...source,
      async pull(id, format) {
        read ??= { id, answer: source.pull(id, format) };
        // The owner may have connected another account since.
        check(read.id === id, "connection changed");
        return await read.answer;
      },
    },
    /** Drops the account's ciphertext. The open scans keep the source to confirm. */
    release() {
      read = null;
    },
  };
}

function pinned(session) {
  exact(session, ["launchId", "userId", "keyGeneration"]);
  const { launchId, ...account } = structuredClone(session);
  generation(launchId);
  return { launchId, account: { connectionId, ...account } };
}

export function createHost({ source: provider, ...rest }, turns = createTurns()) {
  const deps = { ...rest, source: reusing(provider) };
  /** The unfinished scan of each launch. Its pages stay in memory only. */
  const scans = new Map();
  /** Scans whose work has not ended, also after they were closed. */
  let working = 0;
  const requests = new Map();
  /** The scans that wait for the same turn, or null. */
  let joint = null;

  async function counted(launchId, run) {
    const count = requests.get(launchId) ?? 0;
    check(count < maxRequests, "too many requests of one launch");
    requests.set(launchId, count + 1);
    try {
      return await run();
    } finally {
      const left = requests.get(launchId) - 1;
      if (left) requests.set(launchId, left);
      else requests.delete(launchId);
    }
  }

  async function start(source, launchId, account, previous) {
    const older = scans.get(launchId);
    if (older) {
      older.close();
      await older.result.catch(() => {});
    }
    check(working < maxScans, "too many scans");
    const opened = Promise.withResolvers();
    const finished = Promise.withResolvers();
    const scan = { id: crypto.randomUUID(), closed: false };
    const timer = setTimeout(() => scan.close("scan took too long"), scanLimitMs);
    scan.close = (reason = "scan closed") => {
      scan.closed = true;
      clearTimeout(timer);
      if (scans.get(launchId) === scan) scans.delete(launchId);
      const failure = unavailable(reason);
      opened.reject(failure);
      finished.reject(failure);
    };
    scan.finish = finished.resolve;
    scan.result = scanManaged({ ...deps, source }, account, previous, (send) => {
      check(!scan.closed);
      scan.send = send;
      opened.resolve();
      return finished.promise;
    });
    working++;
    const ended = () => {
      working--;
    };
    scan.result.then(ended, ended);
    // A closed scan has no reader left to take its failure.
    for (const promise of [opened.promise, finished.promise]) promise.catch(() => {});
    scan.opened = opened.promise;
    scans.set(launchId, scan);
    return scan;
  }

  // Opens one waiting scan. Its caller gets the answer at once. This returns whether
  // it opened, but only when nothing of the opening runs any more.
  async function open(source, { asked: { launchId, account, previous }, resolve, reject }) {
    let scan;
    try {
      scan = await start(source, launchId, account, previous);
      const unchanged = await Promise.race([scan.result, scan.opened]);
      check(!scan.closed);
      if (unchanged) scan.close();
      resolve(unchanged ?? { kind: "scan", scan: scan.id });
      return true;
    } catch (error) {
      reject(error);
      scan?.close();
      // Its provider read may still run. Nobody else can read until it ends.
      await scan?.result.catch(() => {});
      return false;
    }
  }

  // Opens the scans of a group in one turn. The first one stores a changed account,
  // and the others then find it. If it fails, they read again in the next turn, still
  // before a newer scan of the same launch.
  function take(group, options) {
    const turn = turns(async () => {
      if (joint === group) joint = null;
      const { source, release } = shared(deps.source);
      const [first, ...others] = group;
      try {
        if (await open(source, first))
          await Promise.all(others.map((other) => open(source, other)));
        else if (others.length > 0) take(others, { next: true });
      } finally {
        release();
      }
    }, options);
    turn.catch((error) => {
      if (joint === group) joint = null;
      for (const { reject } of group) reject(error);
    });
  }

  // One provider read takes over a second, so browsers that each wait for their
  // own could not finish a scan in its time. A scan that still waits for its turn
  // therefore takes along the later ones. A launch has one scan at most, so its
  // next one never joins.
  function scan(launchId, account, previous) {
    const { promise, resolve, reject } = Promise.withResolvers();
    const full = joint?.length === maxScans;
    if (!joint || full || joint.some(({ asked }) => asked.launchId === launchId)) {
      joint = [];
      take(joint);
    }
    joint.push({ asked: { launchId, account, previous }, resolve, reject });
    return promise;
  }

  function running(launchId, id) {
    generation(id);
    const scan = scans.get(launchId);
    check(scan?.id === id && scan.send, "no such scan");
    return scan;
  }

  async function page(scan, raw) {
    try {
      const reply = await scan.send(raw);
      check(!scan.closed);
      return { reply };
    } catch (error) {
      scan.close();
      throw error;
    }
  }

  async function finish(scan) {
    try {
      scan.finish(null);
      const { revision } = await scan.result;
      check(!scan.closed);
      return { revision };
    } finally {
      scan.close();
    }
  }

  const confirming = { together: true };
  const operations = {
    scan: [["previous"], (id, account, { previous }) => scan(id, account, previous)],
    page: [
      ["scan", "raw"],
      (id, _, { scan: name, raw }) => turns(() => page(running(id, name), raw), confirming),
    ],
    finish: [
      ["scan"],
      (id, _, { scan: name }) => turns(() => finish(running(id, name)), confirming),
    ],
    exchange: [
      ["previous", "raw", "assertion"],
      (_, account, { previous, raw, assertion }) =>
        turns(async () => ({
          reply: await exchangeManaged(deps, account, previous, raw, assertion ?? undefined),
        })),
    ],
    usernames: [
      ["previous", "raws"],
      (_, account, { previous, raws }) =>
        turns(async () => ({ replies: await usernamesManaged(deps, account, previous, raws) })),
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
      const { launchId, account } = pinned(session);
      check(body && typeof body === "object" && typeof body.op === "string");
      check(Object.hasOwn(operations, body.op));
      const [keys, run] = operations[body.op];
      exact(body, ["op", ...keys]);
      return await counted(launchId, () => run(launchId, account, body));
    },
    /** Closes the scan of a launch that ended. The host accepts no more of its requests. */
    end(launchId) {
      scans.get(launchId)?.close();
    },
  };
}
