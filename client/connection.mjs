// This host is supplied by trusted extension code. There is no remote endpoint,
// provider SDK, bearer token or credential-bearing storage in this adapter.
import { Catalog, acceptReply } from "../.build/credential_client.js";
export { initSync } from "../.build/credential_client.js";

function unavailable() {
  throw new Error("unavailable");
}
function guard(signal) {
  if (signal?.aborted) unavailable();
}

export function createClient({ connectionId, userId, exchange }) {
  const account = { connectionId, userId };
  async function query(stamp, action, assertion, signal, scan) {
    try {
      guard(signal);
      const request = JSON.stringify({ v: 1, id: crypto.randomUUID(), ...account, stamp, action });
      if (request.length > 8192) unavailable();
      const result = await exchange(request, assertion, signal);
      guard(signal);
      if (typeof result !== "string" || result.length > 2 * 1024 * 1024) unavailable();
      const complete = scan ? scan.accept(request, result) : acceptReply(request, result);
      return { complete, ...JSON.parse(result) };
    } catch {
      return unavailable();
    }
  }
  function stampOf(snapshot) {
    if (
      snapshot?.connectionId !== connectionId ||
      snapshot?.userId !== userId ||
      typeof snapshot.snapshotId !== "string" ||
      typeof snapshot.keyGeneration !== "string"
    )
      unavailable();
    return { snapshotId: snapshot.snapshotId, keyGeneration: snapshot.keyGeneration };
  }
  return Object.freeze({
    async catalog(signal) {
      const scan = new Catalog();
      try {
        const items = [];
        let stamp = null;
        for (;;) {
          const page = await query(
            stamp,
            { op: "catalog", offset: items.length },
            undefined,
            signal,
            scan,
          );
          items.push(...page.result.items);
          stamp = page.stamp;
          if (page.complete)
            return { ...account, ...stamp, items, uriContext: page.result.uriContext };
        }
      } finally {
        scan.free();
      }
    },
    async field(snapshot, item, slot, code, signal) {
      const answer = await query(
        stampOf(snapshot),
        { op: "field", item, slot, code },
        undefined,
        signal,
      );
      return answer.result;
    },
    async assertion(snapshot, item, input, signal) {
      const action = { op: "assertion", item, credential: input.credentialId };
      return (await query(stampOf(snapshot), action, JSON.stringify(input), signal)).result;
    },
  });
}
