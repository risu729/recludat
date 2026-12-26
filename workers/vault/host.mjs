// What a browser host may ask Vault on behalf of one managed Pateat.
// The host keeps the session from its own launch record. The guest supplies
// only the body, which never selects an account, an enrollment or a launch.
import { connectionId, generation } from "../ticket.mjs";
import { log } from "../log.mjs";
import { check, exact, unavailable } from "../wire.mjs";
import { exchangeManaged, scanManaged, usernamesManaged } from "./managed.mjs";

// Pateat cancels a read after this time as well.
const scanLimitMs = 15_000;
// Each launch holds one scan at most. This only bounds Vault's memory.
const maxScans = 8;
// Unanswered requests of one launch. A login needs few at once.
const maxRequests = 4;
// Reads of all launches and of management that wait or run.
const maxTurns = 32;
// A shorter wait for a turn is not worth a line in the log.
const longWaitMs = 1000;
// What the body of a request can name.
export const hostOperations = ["scan", "page", "finish", "exchange", "usernames"];

// Sync answers one provider read at a time and refuses the rest. Give the
// account's readers turns, so that two browsers do not fail each other. A read
// can answer its caller early and hold its turn until the work has ended.
export function createTurns() {
  let last = Promise.resolve();
  let count = 0;
  return async (run) => {
    check(count < maxTurns, "too many readers wait");
    const ahead = count;
    count++;
    const asked = Date.now();
    let held;
    const turn = last.then(() => {
      const ms = Date.now() - asked;
      if (ms >= longWaitMs) log("waited for a turn", { ahead, ms });
      return run((work) => {
        held = work;
      });
    });
    last = turn
      .catch(() => {})
      .then(() => held)
      .catch(() => {})
      .then(() => {
        count--;
      });
    return await turn;
  };
}

function pinned(session) {
  exact(session, ["launchId", "userId", "keyGeneration"]);
  const { launchId, ...account } = structuredClone(session);
  generation(launchId);
  return { launchId, account: { connectionId, ...account } };
}

export function createHost(deps, turns = createTurns()) {
  /** The unfinished scan of each launch. Its pages stay in memory only. */
  const scans = new Map();
  /** Scans whose work has not ended, also after they were closed. */
  let working = 0;
  const requests = new Map();

  async function inTurn(launchId, run) {
    const count = requests.get(launchId) ?? 0;
    check(count < maxRequests, "too many requests of one launch");
    requests.set(launchId, count + 1);
    try {
      return await turns(run);
    } finally {
      const left = requests.get(launchId) - 1;
      if (left) requests.set(launchId, left);
      else requests.delete(launchId);
    }
  }

  async function start(launchId, account, previous) {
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
    scan.result = scanManaged(deps, account, previous, (send) => {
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

  async function open(launchId, account, previous, hold) {
    const scan = await start(launchId, account, previous);
    try {
      const unchanged = await Promise.race([scan.result, scan.opened]);
      check(!scan.closed);
      if (!unchanged) return { kind: "scan", scan: scan.id };
      scan.close();
      return unchanged;
    } catch (error) {
      // Its provider read may still run. Nobody else can read until it ends.
      hold(scan.result);
      scan.close();
      throw error;
    }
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

  const operations = {
    scan: [["previous"], (id, account, { previous }, hold) => open(id, account, previous, hold)],
    page: [["scan", "raw"], (id, _, { scan, raw }) => page(running(id, scan), raw)],
    finish: [["scan"], (id, _, { scan }) => finish(running(id, scan))],
    exchange: [
      ["previous", "raw", "assertion"],
      async (_, account, { previous, raw, assertion }) => ({
        reply: await exchangeManaged(deps, account, previous, raw, assertion ?? undefined),
      }),
    ],
    usernames: [
      ["previous", "raws"],
      async (_, account, { previous, raws }) => ({
        replies: await usernamesManaged(deps, account, previous, raws),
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
      const { launchId, account } = pinned(session);
      check(body && typeof body === "object" && typeof body.op === "string");
      check(Object.hasOwn(operations, body.op));
      const [keys, run] = operations[body.op];
      exact(body, ["op", ...keys]);
      return await inTurn(launchId, (hold) => run(launchId, account, body, hold));
    },
    /** Closes the scan of a launch that ended. The host accepts no more of its requests. */
    end(launchId) {
      scans.get(launchId)?.close();
    },
  };
}
