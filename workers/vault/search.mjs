// Search the readable values of opened items. The input is the projection
// that get_item shows, so a hidden value, a secret link target or a seed is
// already gone and cannot influence a result. Only the name of such a field
// takes part.
import { kinds } from "../filter.mjs";
import { finder, sameSpelling, spellings } from "../spelling.mjs";
import { domains, shownField, visibleUri } from "../visible.mjs";

// The MCP Worker refuses a result over 256 KiB.
const sizeLimit = 200 * 1024;
const encoder = new TextEncoder();

const clip = (text, length) => text?.slice(0, length).toWellFormed() ?? null;
const list = (value) => (Array.isArray(value) ? value : [value]);

// Each entry of the result is one alternative, a list of terms to find.
function alternatives({ query, queryMode }) {
  if (query === undefined) return null;
  return list(query).map((text) =>
    (queryMode === "allTerms" ? text.split(/\s+/u) : [text])
      .filter((term) => spellings(term).every(Boolean))
      .map(finder),
  );
}

// A long text can still match as a whole. Only its start is shown.
function shorten({ value, hidden }) {
  if (hidden !== undefined) return { hidden };
  if (typeof value !== "string" || value.length <= 300) return { value };
  return { value: clip(value, 300), truncated: true };
}

function stateOf({ deleted, archived }) {
  return deleted ? "trash" : archived ? "archived" : "active";
}

// The values outside the summary, each with the texts to search in it.
function places(item) {
  const found = item.fields.map(({ name, value, hidden }) => ({
    in: "field",
    name,
    value,
    hidden,
    texts: [name, value],
  }));
  // A term does not cross lines, and one line is enough to show.
  for (const line of (item.notes ?? "").split(/[\r\n]+/u))
    found.push({ in: "notes", name: null, value: line, texts: [line] });
  for (const uri of item.uris)
    found.push({ in: "uri", name: null, value: uri, texts: [uri.replace(/^https?:\/\//iu, "")] });
  for (const kind of kinds.slice(2)) {
    for (const [name, value] of Object.entries(item[kind] ?? {}))
      found.push({ in: kind, name, value, texts: [value] });
  }
  for (const { rpId, rpName, userName, userDisplayName } of item.passkeys) {
    for (const [name, value] of Object.entries({ rpId, rpName, userName, userDisplayName }))
      found.push({ in: "passkey", name, value, texts: [value] });
  }
  return found.map(({ texts, ...place }) => ({
    ...place,
    forms: texts.filter((text) => typeof text === "string").map(spellings),
  }));
}

function findQuery(item, hosts, queries) {
  if (queries === null) return [];
  const summary = [item.name, item.username ?? "", ...hosts].map(spellings);
  const others = places(item);
  const holds = (forms, term) => forms.some(term);
  const matching = queries.filter((terms) =>
    terms.every((term) => holds(summary, term) || others.some(({ forms }) => holds(forms, term))),
  );
  if (!matching.length) return null;
  // A URI adds nothing if the summary already explains the match.
  const explained = matching
    .flat()
    .map((term) =>
      others.filter(
        (place) => holds(place.forms, term) && !(place.in === "uri" && holds(summary, term)),
      ),
    );
  // Show one place for each term before a second one for any.
  const chosen = new Set([...explained.flatMap((found) => found.slice(0, 1)), ...explained.flat()]);
  return [...chosen].slice(0, 5).map(({ in: where, name, ...rest }) => ({
    in: where,
    name: clip(name, 300),
    ...shorten(rest),
  }));
}

function valueMatcher(value) {
  if (value === undefined) return () => true;
  if (typeof value === "boolean") return (field) => field.value === value;
  const finders = list(value).map(finder);
  return (field) => {
    if (typeof field.value !== "string") return false;
    const forms = spellings(field.value);
    return finders.some((find) => find(forms));
  };
}

function fieldFinder({ name, match = "present", value }) {
  const names = list(name);
  const accepts = valueMatcher(value);
  return (fields) => {
    const named = fields.filter(
      (field) => field.name !== null && names.some((text) => sameSpelling(text, field.name)),
    );
    if (match === "missing") return named.length ? null : [];
    const found = named.filter(accepts);
    return match === "present" && !found.length ? null : found;
  };
}

function findFields(fields, finders) {
  const found = new Set();
  for (const find of finders) {
    const matched = find(fields);
    if (matched === null) return null;
    for (const field of matched) found.add(field);
  }
  return [...found]
    .slice(0, 20)
    .map(({ type, name, ...rest }) => ({ type, name: clip(name, 300), ...shorten(rest) }));
}

export function search(items, filter) {
  const { state = "active", kind, favorite, folderId, limit = 100 } = filter;
  const queries = alternatives(filter);
  const finders = (filter.fields ?? []).map(fieldFinder);
  const rows = [];
  let size = 0;
  for (const [index, source] of items.entries()) {
    if (source === null) continue;
    if (state !== "all" && stateOf(source) !== state) continue;
    if (kind !== undefined && kinds[source.type - 1] !== kind) continue;
    if (favorite !== undefined && source.favorite !== favorite) continue;
    if (folderId !== undefined && source.folderId !== folderId) continue;
    const stored = source.uris.flatMap(({ uri }) => uri ?? []);
    const uris = stored.flatMap(visibleUri);
    const item = { ...source, uris, fields: source.fields.map(shownField) };
    const hosts = domains(stored);
    const fields = findFields(item.fields, finders);
    const matches = fields && findQuery(item, hosts, queries);
    if (!matches) continue;
    const { id, type, revisionDate, hasTotp, cardNumber } = item;
    // These cuts keep one row far below the size limit, whatever the item has.
    const row = {
      id,
      name: clip(item.name, 1000),
      type,
      folderId: item.folderId,
      favorite: item.favorite,
      revisionDate,
      username: clip(item.username, 1000),
      hasTotp,
      cardNumber,
      state: stateOf(item),
      hosts: hosts.slice(0, 100).map((host) => clip(host, 253)),
      matches,
      fields,
    };
    size += encoder.encode(JSON.stringify(row)).byteLength;
    // Stop before this item, so that the next call starts with it.
    if (rows.length === limit || (rows.length > 0 && size > sizeLimit))
      return { rows, scanned: index };
    rows.push(row);
  }
  return { rows, scanned: items.length };
}
