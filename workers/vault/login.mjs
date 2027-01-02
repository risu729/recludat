// Gives a Worker that signs in by itself what the owner released to it. The
// Worker names a sign-in page. The item alone decides what the Worker gets.
import {
  INITIAL_PASSKEY_POLICY as policy,
  admitGetRequest,
  matchingPasskeys,
} from "../../packages/provider/src/passkeys/index.ts";
import { mapLocalPasskeyCredentials } from "../../packages/provider/src/passkeys.ts";
import { createBitwardenUriMatcher } from "../../packages/provider/src/uri.ts";
import { openProvider, readField, signSelection } from "../provider.mjs";
import { isAlias, mark, parts } from "../login-workers.mjs";
import { connectionId } from "../ticket.mjs";
import { check, exact } from "../wire.mjs";

const fieldType = { text: 0, hidden: 1 };

// The owner releases an item with a text field named `mark`, for example
// "<alias>+username+password+PIN+card=main". The Worker with that alias gets only
// what follows it: one of the parts, the field with that name, or the text after
// "=" under that name. A comma separates several Workers.

/** What the caller asks for, or undefined if it is not a valid request. */
export function loginRequest(input) {
  try {
    const { url, ...rest } = structuredClone(input);
    exact(rest, []);
    check(typeof url === "string" && url.length <= 2048);
    const page = new URL(url);
    // Some saved addresses are compared as text, so only the usual form is taken.
    check(page.href === url && page.protocol === "https:" && !page.username && !page.password);
    return { url };
  } catch {
    return undefined;
  }
}

/**
 * What the caller asks Vault to sign, or undefined if Vault would not sign it
 * for this page. The options come from the site.
 */
export function signRequest(input, options) {
  const page = loginRequest(input);
  if (!page) return undefined;
  const { origin } = new URL(page.url);
  const asked = { origin, request: options, userActivation: false };
  const admission = admitGetRequest({ ...asked, policy });
  return admission.kind === "claim" ? { ...page, asked, scope: admission.request } : undefined;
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

const readable = ({ type, code }) => Object.values(fieldType).includes(type) && !code;
const textAt = async (provider, item, index) =>
  (await readField(provider, item.id, "custom." + index, false, 0)).value || undefined;

// The value of a text or hidden field that occurs once, or undefined if it has
// none. What looks like a seed for one-time codes is never returned as text.
async function custom(provider, item, name) {
  const index = item.fields.findIndex((field) => field.name === name);
  if (index < 0) return undefined;
  if (item.fields.some((field, other) => other !== index && field.name === name))
    stop("unsupported");
  if (!readable(item.fields[index])) stop("unsupported");
  return await textAt(provider, item, index);
}

// The names of what one entry of a mark releases, or undefined if the entry is
// wrong. A name has the text that the mark gives it, or undefined. A listed
// alias that ends a part behind a space begins the next entry, whose comma is
// missing, as in "chat+card=main vpass+password".
function namesOf(entry, listed) {
  if (entry.length === 0) return undefined;
  const joined = (part) => listed.includes(/[\s;]([a-z0-9-]+)$/u.exec(part)?.[1]);
  if (entry.slice(0, -1).some(joined)) return undefined;
  const names = new Map();
  for (const part of entry) {
    const [name, ...text] = part.split("=");
    const fixed = text.length > 0 ? text.join("=").trim() : undefined;
    const key = name.trim();
    if (!key || key === mark || names.has(key)) return undefined;
    if (fixed === "" || (fixed && parts.includes(key))) return undefined;
    names.set(key, fixed);
  }
  return names;
}

// Whether the text has the alias as a word of its own, in any letter case.
const mentions = (text, alias) =>
  text
    .toLowerCase()
    .split(/[^a-z0-9-]+/u)
    .includes(alias);

// What a mark says to one Worker. `names` is what it releases to it. `wrong`
// tells of a mistake that concerns this Worker, and `unclear` of one that may
// concern any. A mistake in the entry of another Worker is not its business,
// unless this one's alias is in there, as after a forgotten comma. Text that is no
// entry of its own belongs to the one before it, because its comma may be part of
// a release. An entry may name a Worker that is not listed yet, or no longer.
function read(value, { alias, listed }) {
  let names;
  let unclear = false;
  let owner;
  for (const entry of value.split(",")) {
    const [name, ...rest] = entry.split("+").map((part) => part.trim());
    const released = isAlias(name) ? namesOf(rest, listed) : undefined;
    const known = listed.includes(name);
    if (known || released) owner = name;
    if (!released && (owner === alias || mentions(entry, alias))) return { wrong: true };
    if (name === alias) {
      if (names) return { wrong: true };
      names = released;
    }
    unclear ||= !known;
  }
  return { names, unclear };
}

async function readMarks(provider, item, worker) {
  const marks = [...item.fields.entries()].filter(([, field]) => field.name === mark);
  const values = [];
  for (const [index, field] of marks)
    if (readable(field)) values.push((await textAt(provider, item, index)) ?? "");
  const proper = marks.every(([, { type, code }]) => type === fieldType.text && !code);
  // A cleared field takes back what it released.
  if (marks.length === 0 || (proper && values.every((value) => value === ""))) return {};
  if (proper && marks.length === 1) return read(values[0], worker);
  return values.some((value) => mentions(value, worker.alias))
    ? { wrong: true }
    : { unclear: true };
}

// The items that release something to this Worker. A mistake that names the
// Worker stops the whole answer. One that may be meant for any Worker counts
// only if nothing else answers, so that it does not look like a missing item.
// An item that is only a possible match would stop every page, so its mistakes
// do not count.
async function choose(provider, request, worker) {
  const chosen = [];
  let unclear = false;
  const context = { ...request, uriContext: provider.uriContext };
  for (const { item, sure } of candidates(provider.items, context)) {
    const marked = await readMarks(provider, item, worker);
    if (sure ? marked.wrong : marked.names) stop("unsupported");
    if (marked.names) chosen.push({ item, names: marked.names });
    unclear ||= sure && marked.unclear === true;
  }
  return { chosen, unclear };
}

async function currentCode(provider, item, now) {
  try {
    const code = await readField(provider, item.id, "login.totp-code", true, now);
    return { value: code.value, validUntilMs: code.validUntilMs };
  } catch {
    // The stored value is no seed that Vault can use.
    return stop("unsupported");
  }
}

// Whatever the owner released must be there.
async function values(provider, { item, names }, now) {
  const text = async (slot) => (await readField(provider, item.id, slot, false, 0)).value;
  const login = {};
  for (const part of ["username", "password", "totp"])
    if (names.has(part) && !item[part]) stop("missing", { field: part });
  for (const part of ["username", "password"])
    if (names.has(part)) login[part] = await text("login." + part);
  if (names.has("totp")) login.totp = await currentCode(provider, item, now);
  const fields = {};
  for (const [field, fixed] of names) {
    if (parts.includes(field)) continue;
    const value = fixed ?? (await custom(provider, item, field));
    if (value === undefined) stop("missing", { field });
    // A name such as __proto__ must stay an ordinary key.
    Object.defineProperty(fields, field, { value, enumerable: true });
  }
  return { ...login, fields };
}

const answering = (work) => async (provider, request, worker, binding) => {
  let unclear = false;
  try {
    const found = await choose(provider, request, worker);
    ({ unclear } = found);
    return { status: "ok", ...(await work(provider, request, found.chosen, binding)) };
  } catch (error) {
    if (!(error instanceof Stop)) throw error;
    return unclear && error.answer.status === "none" ? { status: "unsupported" } : error.answer;
  }
};

/**
 * What is released to the Worker for its page, for every item that releases
 * more than a passkey.
 */
export const collect = answering(async (provider, _request, chosen) => {
  const released = chosen.filter(({ names }) =>
    [...names.keys()].some((name) => name !== "passkey"),
  );
  if (released.length === 0) stop("none");
  const now = Date.now();
  const logins = [];
  for (const entry of released) logins.push(await values(provider, entry, now));
  return { logins };
});

/** The signature of the one released passkey that fits what the site asks for. */
export const sign = answering(async (provider, { asked, scope }, chosen, binding) => {
  const released = chosen.filter(({ names }) => names.has("passkey"));
  if (released.length === 0) stop("none");
  const fitting = [];
  for (const { item } of released) {
    const { id, credentials } = item;
    if (credentials.length === 0) stop("missing", { field: "passkey" });
    const mapped = mapLocalPasskeyCredentials({ ...binding, itemId: id, credentials });
    if (!mapped.ok || mapped.data[0].counter !== 0) stop("unsupported");
    for (const { credentialId } of matchingPasskeys(scope, mapped.data))
      fitting.push({ id, credentialId });
  }
  if (fitting.length === 0) stop("refused");
  if (fitting.length > 1) stop("unsupported");
  const [{ id, credentialId }] = fitting;
  const { kind: _kind, ...assertion } = await signSelection(provider, binding, id, {
    ...asked,
    credentialId,
  });
  return { assertion };
});

// Everything comes from one provider read, which must still hold before any
// answer leaves, also one without a login.
// `worker` has the alias of the caller and all that are `listed`.
export async function readLogin({ account, openSnapshot }, answer, request, worker) {
  return await account.use(async (state) => {
    const { data, enrollment, userId, snapshotId } = state;
    const provider = await openProvider(openSnapshot, data, enrollment, { op: "logins" });
    let result;
    try {
      result = await answer(provider, request, worker, { connectionId, userId, snapshotId });
    } finally {
      provider.close();
    }
    account.confirm(state);
    return result;
  });
}
