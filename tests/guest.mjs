import { readFileSync } from "node:fs";
import { createClient, initSync } from "../packages/client/src/index.ts";
import { connectionId } from "../workers/ticket.mjs";

initSync({ module: new WebAssembly.Module(readFileSync(".build/credential_client_bg.wasm")) });

// What the managed extension does over its transport, one message at a time.
// Bodies cross as JSON, so nothing depends on a shared object.
export function guest(host, session, seen = []) {
  const send = async (body) => {
    seen.push(body.op);
    return JSON.parse(
      JSON.stringify(await host.request(session, JSON.parse(JSON.stringify(body)))),
    );
  };
  const { launchId: _, ...account } = session;
  const client = (calls) => createClient({ connectionId, ...account, ...calls });
  const page = (scan) =>
    client({
      exchange: async (raw) => (await send({ op: "page", scan, raw })).reply,
    }).catalog();
  return {
    page,
    async scan(previous = null) {
      const opened = await send({ op: "scan", previous });
      if (opened.kind === "unchanged") return opened;
      const { scan } = opened;
      const catalog = await page(scan);
      return { kind: "catalog", catalog, ...(await send({ op: "finish", scan })) };
    },
    selection: (previous) =>
      client({
        exchange: async (raw, assertion) =>
          (await send({ op: "exchange", previous, raw, assertion: assertion ?? null })).reply,
        exchangeUsernames: async (raws) =>
          (await send({ op: "usernames", previous, raws })).replies,
      }),
  };
}
