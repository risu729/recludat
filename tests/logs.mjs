import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fixture } from "./runtime.mjs";
import { network } from "./signer.mjs";

const source = `export default {
  async tail(events) {
    await fetch("https://logs.invalid/", { method: "POST", body: JSON.stringify(events) });
  },
};`;

/** Receives everything that the given Workers log, as Workers Logs would. */
export function recorder(...workers) {
  const events = [];
  const worker = fixture("logs", source, {});
  worker.dev = network(async (request) => {
    events.push(...(await request.json()));
    return new Response(null, { status: 204 });
  });
  for (const { config } of workers) config.tailConsumers = [{ worker: "logs" }];
  return { worker, events };
}

// The only properties of a line, and what each can hold.
const code = /^[a-z][a-zA-Z-]{1,30}$/u;
const shape = {
  message: /^[a-zA-Z][a-zA-Z -]{1,50}$/u,
  operation: code,
  tool: /^[a-z_]{1,30}$/u,
  status: /^(?:\d{3}|[a-z-]{1,30})$/u,
  reason: code,
  answer: code,
  error: /^[a-zA-Z][a-zA-Z0-9 :_-]{1,80}$/u,
  worker: /^[0-9a-f]{32}$/u,
  audience: /^recludat-(?:sync|vault)\/[a-z0-9-]{1,30}$/u,
  sent: /^(?:true|false)$/u,
  ahead: /^\d{1,2}$/u,
  ms: /^\d{1,6}$/u,
};
const documented = readFileSync("docs/logs.md", "utf8");

// These name a choice of Recludat and not a value.
const choices = "kind type state status reason operation field changedBy client".split(" ");

/** Every text of at least four characters in a value and in the JSON it holds. */
export function textsOf(value) {
  if (typeof value === "string") {
    if (/^\s*[[{]/u.test(value)) {
      try {
        return textsOf(JSON.parse(value));
      } catch {
        // Not JSON.
      }
    }
    return value.length < 4 ? [] : [value];
  }
  if (!value || typeof value !== "object") return [];
  return Object.entries(value).flatMap(([key, held]) =>
    choices.includes(key) ? [] : textsOf(held),
  );
}

/** Checks each line and every other part of the events for what must not be there. */
export function assertClean(events, secrets) {
  const lines = events.flatMap(({ logs }) => logs.map(({ message }) => message));
  const written = JSON.stringify(lines);
  const everything = JSON.stringify(events);
  // Times and addresses in the other parts can have a short text by chance.
  const holds = (text) => (text.length < 8 ? written : everything).includes(text);
  const found = secrets.filter((text) => holds(JSON.stringify(text).slice(1, -1)));
  assert.deepEqual([...new Set(found)], []);
  // Neither a token nor sealed data, nor the ID of an item, launch or attempt.
  assert.doesNotMatch(everything, /eyJ[\w-]{10}|[\w-]{20}\.[\w-]{20}/u);
  assert.doesNotMatch(written, /[0-9a-f]{8}-[0-9a-f]{4}-/u);
  for (const message of lines) {
    assert.equal(message.length, 1);
    const [line] = message;
    for (const [name, value] of Object.entries(line))
      assert.match(String(value), shape[name] ?? /^$/u, name);
    assert.ok(documented.includes("`" + line.message + "`"), "Not in docs: " + line.message);
  }
  return lines.map(([line]) => line);
}

/** Waits for the logs of requests that have just been answered. */
export async function settled(events) {
  for (let count = -1; count !== events.length;) {
    count = events.length;
    await new Promise((resolve) => setTimeout(resolve, 250));
  }
}
