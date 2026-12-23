// The trusted host owns the authenticated exchange. No remote endpoint,
// provider SDK, bearer token or credential storage belongs in this client.
import { Catalog, acceptReply, initSync as initialize } from "../../../.build/credential_client.js";

export function initSync({ module }: { module: WebAssembly.Module }): void {
  initialize({ module });
}

export interface Account {
  readonly connectionId: string;
  readonly userId: string;
}

interface Stamp {
  readonly snapshotId: string;
  readonly keyGeneration: string;
}

export type Snapshot = Account & Stamp;

export interface CatalogSnapshot extends Snapshot {
  readonly items: readonly unknown[];
  readonly uriContext: unknown;
}

export type Exchange = (
  request: string,
  assertion?: string,
  signal?: AbortSignal,
) => Promise<string | null>;

/** Answers requests for the usernames of up to 32 items, in order, after one shared
 * freshness check. `null` when any of them is unavailable. */
export type ExchangeUsernames = (
  requests: readonly string[],
  signal?: AbortSignal,
) => Promise<readonly string[] | null>;

function unavailable(): never {
  throw new Error("unavailable");
}

function guard(signal?: AbortSignal): void {
  if (signal?.aborted) unavailable();
}

export function createClient({
  connectionId,
  userId,
  exchange,
  exchangeUsernames,
}: Account & { exchange: Exchange; exchangeUsernames?: ExchangeUsernames }) {
  const account = { connectionId, userId };
  function encode(stamp: Stamp | null, action: object): string {
    const request = JSON.stringify({ v: 1, id: crypto.randomUUID(), ...account, stamp, action });
    if (request.length > 8192) unavailable();
    return request;
  }
  async function query(
    stamp: Stamp | null,
    action: object,
    assertion?: string,
    signal?: AbortSignal,
    scan?: Catalog,
  ) {
    try {
      guard(signal);
      const request = encode(stamp, action);
      const result = await exchange(request, assertion, signal);
      guard(signal);
      if (typeof result !== "string" || result.length > 2 * 1024 * 1024) unavailable();
      // The Rust wire validator checks the entire envelope before parsing.
      const complete = scan ? scan.accept(request, result) : acceptReply(request, result);
      const reply = JSON.parse(result) as { stamp: Stamp; result: unknown };
      return { ...reply, complete };
    } catch {
      return unavailable();
    }
  }
  function stampOf(snapshot: Snapshot): Stamp {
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
    async catalog(signal?: AbortSignal): Promise<CatalogSnapshot> {
      const scan = new Catalog();
      try {
        const items: unknown[] = [];
        let stamp: Stamp | null = null;
        for (;;) {
          const page = await query(
            stamp,
            { op: "catalog", offset: items.length },
            undefined,
            signal,
            scan,
          );
          const result = page.result as Pick<CatalogSnapshot, "items" | "uriContext">;
          items.push(...result.items);
          stamp = page.stamp;
          if (page.complete) return { ...account, ...stamp, items, uriContext: result.uriContext };
        }
      } finally {
        scan.free();
      }
    },
    async field(
      snapshot: Snapshot,
      item: string,
      slot: string,
      code: boolean,
      signal?: AbortSignal,
    ) {
      const answer = await query(
        stampOf(snapshot),
        { op: "field", item, slot, code },
        undefined,
        signal,
      );
      return answer.result;
    },
    /** The usernames of distinct items, all read in one freshness check or none. */
    async usernames(
      snapshot: Snapshot,
      items: readonly string[],
      signal?: AbortSignal,
    ): Promise<unknown[]> {
      const stamp = stampOf(snapshot);
      try {
        guard(signal);
        if (!exchangeUsernames || items.length === 0 || items.length > 32) unavailable();
        const requests = items.map((item) =>
          encode(stamp, { op: "field", item, slot: "login.username", code: false }),
        );
        const replies = await exchangeUsernames(requests, signal);
        guard(signal);
        if (!Array.isArray(replies) || replies.length !== requests.length) unavailable();
        let size = 0;
        return requests.map((request, index) => {
          const reply: unknown = replies[index];
          if (typeof reply !== "string") unavailable();
          size += reply.length;
          if (size > 2 * 1024 * 1024) unavailable();
          acceptReply(request, reply);
          return (JSON.parse(reply) as { result: unknown }).result;
        });
      } catch {
        return unavailable();
      }
    },
    async assertion<T extends { credentialId: string }>(
      snapshot: Snapshot,
      item: string,
      input: T,
      signal?: AbortSignal,
    ) {
      const action = { op: "assertion", item, credential: input.credentialId };
      return (await query(stampOf(snapshot), action, JSON.stringify(input), signal)).result;
    },
  });
}
