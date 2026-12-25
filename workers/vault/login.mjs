// Selects saved logins for a Worker that signs in by itself. The Worker names a
// sign-in page and gets one login, or the marked ones, or a reason. It never
// gets a list, a name or a count of what else is saved.
import { createBitwardenUriMatcher } from "../../packages/provider/src/uri.ts";
import { readField } from "../provider.mjs";
import { connectionId } from "../ticket.mjs";
import { check, exact, stampOf } from "../wire.mjs";
import { freshAccount } from "./account.mjs";
import { openVerified } from "./operations.mjs";

const fieldType = { text: 0, hidden: 1 };
const maxFields = 16;
const label = (value) => typeof value === "string" && value.length > 0 && value.length <= 256;

// The mark is a text field that the owner adds to an item, with this name.
export const mark = "kogane";

/** What the caller asks for, or undefined if it is not a valid request. */
export function loginRequest(input) {
  try {
    const { url, fields = [], many = false, name = null, ...rest } = structuredClone(input);
    exact(rest, []);
    check(typeof url === "string" && url.length <= 2048);
    const page = new URL(url);
    // Some saved addresses are compared as text, so only the usual form is taken.
    check(page.href === url && page.protocol === "https:" && !page.username && !page.password);
    check(Array.isArray(fields) && fields.length <= maxFields && fields.every(label));
    check(new Set(fields).size === fields.length);
    check(typeof many === "boolean" && (name === null || (!many && label(name))));
    return { url, fields, many, name };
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

async function choose(provider, request) {
  const found = candidates(provider.items, { ...request, uriContext: provider.uriContext });
  const marked = [];
  for (const candidate of found) {
    const { item } = candidate;
    const field = item.fields.find((entry) => entry.name === mark);
    if (!field) continue;
    if (field.type !== fieldType.text) stop("unsupported");
    marked.push({ ...candidate, name: await custom(provider, item, mark) });
  }
  if (request.many) {
    if (marked.length === 0) stop("none");
    if (marked.some(({ sure }) => !sure)) stop("unsupported");
    if (marked.some(({ name }) => name === undefined)) stop("missing", { field: mark });
    if (new Set(marked.map(({ name }) => name)).size !== marked.length) stop("several");
    return marked;
  }
  const { name } = request;
  const wanted = name === null ? marked : marked.filter((entry) => entry.name === name);
  // Without any mark, one match is enough.
  const chosen = name === null && wanted.length === 0 ? found : wanted;
  if (chosen.some(({ sure }) => !sure)) stop("unsupported");
  if (chosen.length !== 1) stop(chosen.length === 0 ? "none" : "several");
  return chosen;
}

// The caller decides whether it needs a username or a password that is not
// there. It cannot do without a field that it names.
async function values(provider, { item, name = null }, { fields: names, many }) {
  const login = {};
  for (const slot of ["username", "password"])
    login[slot] = item[slot]
      ? (await readField(provider, item.id, "login." + slot, false, 0)).value
      : null;
  const fields = {};
  for (const field of names) {
    const value = await custom(provider, item, field);
    if (value === undefined) stop("missing", { field, ...(many ? { name } : {}) });
    // A name such as __proto__ must stay an ordinary key.
    Object.defineProperty(fields, field, { value, enumerable: true });
  }
  return { name, ...login, fields };
}

export async function collect(provider, request) {
  try {
    const chosen = await choose(provider, request);
    const logins = [];
    for (const entry of chosen) logins.push(await values(provider, entry, request));
    return { status: "ok", logins };
  } catch (error) {
    if (error instanceof Stop) return error.answer;
    throw error;
  }
}

// Everything comes from one provider read, which is confirmed again before any
// answer. An answer without a login is confirmed as well.
export async function readLogin({ store, source, openSnapshot }, request) {
  const { control } = await freshAccount(store, source, openSnapshot);
  const record = control.current(connectionId);
  const { provider } = await openVerified(openSnapshot, record, record.ciphertext, {
    op: "logins",
  });
  let answer;
  try {
    check(provider.securityVersion === record.enrollment.metadata.securityVersion);
    answer = await collect(provider, request);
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
