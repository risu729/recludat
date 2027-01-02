import { createClient } from "../packages/client/src/index.ts";
import { connectionId } from "../workers/ticket.mjs";
import {
  exchangeManaged,
  finishScan,
  nextPage,
  startScan,
  usernamesManaged,
} from "../workers/vault/managed.mjs";
import { setup } from "./registered.mjs";

// An enrolled account over the production store and WASM module, with the packaged
// client's wire validator. Only the upstream is synthetic.
export async function register(t, name, enrollment) {
  const sync = await setup(t, name, enrollment);
  const { deps, calls, opened } = sync;
  await sync.activate();
  calls.length = 0;
  opened.length = 0;
  const session = { connectionId, userId: sync.session.userId, keyGeneration: sync.id };
  const offsets = [];
  function consume(send) {
    return createClient({
      ...session,
      exchange(raw, assertion) {
        offsets.push(JSON.parse(raw).action.offset);
        return send(raw, assertion);
      },
    }).catalog();
  }
  const scan = async (previous = null, reader = consume) => {
    const started = await startScan(deps, session, previous);
    const { pages, revision } = started;
    if (!pages) return { kind: "unchanged", revision };
    const catalog = await reader(async (raw) => nextPage(deps, started, raw));
    return { kind: "catalog", catalog, revision: finishScan(deps, started) };
  };
  const selection = (revision) =>
    createClient({
      ...session,
      exchange: (raw, input) => exchangeManaged(deps, session, revision, raw, input),
      exchangeUsernames: (raws) => usernamesManaged(deps, session, revision, raws),
    });
  const field = ({ catalog, revision }, slot = "login.password") =>
    selection(revision).field(catalog, catalog.items.at(-1).id, slot, slot === "login.totp-code");
  return { sync, session, deps, opened, offsets, consume, scan, selection, field };
}

/** Lets each provider read take 5 seconds on the clock, so that none is used again. */
export function slowReads(t, { upstream }) {
  const { fetch } = upstream;
  const { now } = Date;
  let ms = 0;
  t.mock.method(Date, "now", () => now() + ms);
  upstream.fetch = async (url, init) => {
    try {
      return await fetch(url, init);
    } finally {
      if (url.endsWith("/sync")) ms += 5000;
    }
  };
}
