// Selects saved logins for a Worker that signs in by itself. The Worker names a
// sign-in page and gets the logins that the owner released to it, or a reason.
// The answer names no other item.
import { createBitwardenUriMatcher } from "../../packages/provider/src/uri.ts";
import { readField } from "../provider.mjs";
import { connectionId } from "../ticket.mjs";
import { check, exact, stampOf } from "../wire.mjs";
import { freshAccount } from "./account.mjs";
import { openVerified } from "./operations.mjs";

const fieldType = { text: 0, hidden: 1 };
const maxFields = 16;
const label = (value) => typeof value === "string" && value.length > 0 && value.length <= 256;

// The owner releases an item to a Worker with a text field of this name. Its
// value is the ID of the Worker, or several IDs separated by commas.
export const mark = "kogane";
const workerId = /^[0-9a-f]{32}$/u;

/** What the caller asks for, or undefined if it is not a valid request. */
export function loginRequest(input) {
  try {
    const { url, fields = [], ...rest } = structuredClone(input);
    exact(rest, []);
    check(typeof url === "string" && url.length <= 2048);
    const page = new URL(url);
    // Some saved addresses are compared as text, so only the usual form is taken.
    check(page.href === url && page.protocol === "https:" && !page.username && !page.password);
    check(Array.isArray(fields) && fields.length <= maxFields && fields.every(label));
    check(new Set(fields).size === fields.length && !fields.includes(mark));
    return { url, fields };
  } catch {
    return undefined;
  }
}

class Stop extends Error {
  constructor(answer) {
    super("stopped");
    this.answer = answer;
  }
}
const stop = (status, rest) => {
  throw new Stop({ status, ...rest });
};

// Vault does not run regular expressions and never guesses a missing setting.
// Such a URI, unless another one matches, makes the item a possible match only.
function candidates(items, { url, uriContext }) {
  const matcher = createBitwardenUriMatcher(url, uriContext);
  check(matcher.ok);
  const undecided = ({ reason }) => !["unsupported-uri-scheme", "invalid-uri"].includes(reason);
  const found = [];
  for (const item of items) {
    if (item.type !== 1 || item.inactive) continue;
    const result = matcher.data.evaluate(item.uris);
    const sure = result.ok && result.data.matched;
    if (sure || !result.ok || result.data.unavailableUris.some(undecided))
      found.push({ item, sure });
  }
  return found;
}

// The value of a text or hidden field that occurs once, or undefined if it has
// none. What looks like a seed for one-time codes is never returned as text.
async function custom(provider, item, name) {
  const index = item.fields.findIndex((field) => field.name === name);
  if (index < 0) return undefined;
  const { type, code } = item.fields[index];
  if (item.fields.some((field, other) => other !== index && field.name === name))
    stop("unsupported");
  if (!Object.values(fieldType).includes(type) || code) stop("unsupported");
  try {
    return (await readField(provider, item.id, "custom." + index, false, 0)).value || undefined;
  } catch {
    // The checks above leave only a field without a value.
    return undefined;
  }
}

// The Workers that the owner released an item to. If the item is for this page
// but its mark is wrong, the whole answer stops, so that a mistake does not look
// like a missing item. One that is only a possible match would stop every page.
async function releasedTo(provider, { item, sure }) {
  const marks = item.fields.filter((field) => field.name === mark);
  if (marks.length === 0) return [];
  const readable = marks.length === 1 && marks[0].type === fieldType.text && !marks[0].code;
  const value = readable ? await custom(provider, item, mark) : undefined;
  const ids = (value ?? "").split(",").map((id) => id.trim());
  if (ids.every((id) => workerId.test(id))) return ids;
  return sure ? stop("unsupported") : [];
}

async function choose(provider, request, worker) {
  const chosen = [];
  const context = { ...request, uriContext: provider.uriContext };
  for (const candidate of candidates(provider.items, context))
    if ((await releasedTo(provider, candidate)).includes(worker)) {
      if (!candidate.sure) stop("unsupported");
      chosen.push(candidate.item);
    }
  if (chosen.length === 0) stop("none");
  return chosen;
}

// The caller decides whether it needs a username or a password that is not
// there. It cannot do without a field that it names.
async function values(provider, item, { fields: names }) {
  const login = {};
  for (const slot of ["username", "password"])
    login[slot] = item[slot]
      ? (await readField(provider, item.id, "login." + slot, false, 0)).value
      : null;
  const fields = {};
  for (const field of names) {
    const value = await custom(provider, item, field);
    if (value === undefined) stop("missing", { field });
    // A name such as __proto__ must stay an ordinary key.
    Object.defineProperty(fields, field, { value, enumerable: true });
  }
  return { ...login, fields };
}

export async function collect(provider, request, worker) {
  try {
    const logins = [];
    for (const item of await choose(provider, request, worker))
      logins.push(await values(provider, item, request));
    return { status: "ok", logins };
  } catch (error) {
    if (error instanceof Stop) return error.answer;
    throw error;
  }
}

// Everything comes from one provider read, which is confirmed again before any
// answer. An answer without a login is confirmed as well.
export async function readLogin({ store, source, openSnapshot }, request, worker) {
  const { control } = await freshAccount(store, source, openSnapshot);
  const record = control.current(connectionId);
  const { provider } = await openVerified(openSnapshot, record, record.ciphertext, {
    op: "logins",
  });
  let answer;
  try {
    check(provider.securityVersion === record.enrollment.metadata.securityVersion);
    answer = await collect(provider, request, worker);
  } finally {
    provider.close();
  }
  check((await control.confirm(connectionId, stampOf(record), record.digest)) === true);
  return answer;
}

/** Whether only a new enrollment by the owner can help. */
export async function disconnected(store, source) {
  const { id, phase } = await store.ownerStatus();
  return phase !== "active" || (await source.lost(id)) === true;
}
