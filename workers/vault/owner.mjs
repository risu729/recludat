// What the owner page can do with the connection and the saved history. The Durable
// Object has verified the owner's sign-in before it runs any of this.
import { log, known, timed } from "../log.mjs";
import { generation, newTicket } from "../ticket.mjs";
import { accountLabel, check, exact, fingerprint } from "../wire.mjs";
import { accountLabelOf, finish, relay } from "./enrollment.mjs";
import { giveUp } from "./former.mjs";

// The page needs one name for everything that only a revocation can clear.
const states = { empty: "empty", active: "active", pending: "incomplete", unusable: "incomplete" };

// Names one connection or attempt without giving its ID.
function revisionOf(id) {
  return fingerprint(JSON.stringify(["connection-v1", id]));
}

/**
 * `deps` has the store, the account, its history and journal, and what asks the
 * provider and opens items. `schedule` sets the alarm
 * after a write, and `follow` does so without failing.
 */
export function createOwner(deps) {
  const { store, account, journal, versions, receipts, storage } = deps;

  async function inspect() {
    const { phase, id } = await store.ownerStatus();
    return { id, state: states[phase], revision: await revisionOf(id) };
  }
  // The state that the page has seen. A stale tab cannot change a newer one.
  async function seen(revision) {
    const current = await inspect();
    check(current.revision === revision, "connection changed");
    return current;
  }
  // Without this answer the owner can still see and revoke the connection.
  async function connectedAccount() {
    try {
      const label = await accountLabelOf(store);
      accountLabel(label);
      return label;
    } catch (error) {
      log("account not shown", { error });
      return null;
    }
  }

  const operations = {
    state: [
      [],
      async () => {
        const { state, revision } = await inspect();
        return { state, revision, account: state === "active" ? await connectedAccount() : null };
      },
    ],
    // Opening the page brings the history of the former Workers here, once.
    saved: [
      [],
      async () => {
        await deps.takeOver?.();
        return { versions: versions.count(), changes: receipts.count() };
      },
    ],
    // Both outlive a revocation, so the owner needs a way to delete them.
    "clear-saved": [
      [],
      async () => {
        storage.transactionSync(() => {
          versions.clear();
          receipts.clear();
          giveUp(storage);
        });
        await deps.follow();
        return { ok: true };
      },
    ],
    start: [
      ["revision", "server"],
      async ({ revision, server }) => {
        const { id, state } = await seen(revision);
        check(state === "empty");
        const ticket = newTicket(server);
        await store.begin(id, ticket);
        await deps.schedule();
        // Lets the page clear this attempt, and no other one, if it fails.
        return { id: ticket.id, pending: await revisionOf(ticket.id) };
      },
    ],
    revoke: [
      ["revision"],
      async ({ revision }) => {
        const { id } = await seen(revision);
        check(account.revoke(id));
        journal.clear();
        await deps.follow();
        return { ok: true };
      },
    ],
    relay: [
      ["id", "index", "request"],
      async ({ id, index, request }) => {
        generation(id);
        return { reply: await relay(deps, id, index, request) };
      },
    ],
    finish: [
      ["id", "userKey", "securityVersion", "digest"],
      async ({ id, ...unlocked }) => {
        generation(id);
        check(await finish(deps, id, unlocked));
        await deps.follow();
        return { ok: true, revision: await revisionOf(id) };
      },
    ],
  };

  return (message) => {
    const op = known(message?.op, Object.keys(operations));
    return timed("owner request", { operation: op }, async () => {
      check(Object.hasOwn(operations, op));
      const [keys, run] = operations[op];
      exact(message, ["op", ...keys]);
      return await run(message);
    });
  };
}
