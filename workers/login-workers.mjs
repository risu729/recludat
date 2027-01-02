// The Workers that may ask for a login, each with the name that the owner's items
// use for it. A Worker that is created again has a new ID. Only the setting
// changes then, and no item.
import * as v from "valibot";
import { cloudflareId } from "./schemas.mjs";
import { check } from "./wire.mjs";

// What an item can release besides its own fields. A name of a Worker must differ.
export const parts = ["username", "password", "totp", "passkey"];
/** The text field with which the owner releases an item. */
export const mark = "recludat";

const alias = /^[a-z][a-z0-9-]{0,31}$/u;
// The same rule as in crates/recludat-core/src/release.rs.
export const isAlias = (text) =>
  alias.test(text) && !v.is(cloudflareId, text) && ![...parts, mark].includes(text);

/** The IDs by alias, from "<alias>=<Worker ID>,...", or from "none". */
export function loginWorkers(text) {
  const workers = new Map();
  for (const entry of text && text !== "none" ? text.split(",") : []) {
    const [name, worker, ...rest] = entry.split("=");
    check(
      isAlias(name) && v.is(cloudflareId, worker) && rest.length === 0,
      "invalid LOGIN_WORKERS",
    );
    check(!workers.has(name) && ![...workers.values()].includes(worker), "invalid LOGIN_WORKERS");
    workers.set(name, worker);
  }
  return workers;
}
