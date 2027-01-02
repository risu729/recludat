// The search request, as the MCP Worker accepts it and Vault checks it again.
import * as v from "valibot";

const uuid = v.pipe(v.string(), v.regex(/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/));
// The search leaves out marks, spaces and characters without a shape of their
// own. Text of these alone, such as "-", would match everything.
const searched = /[^\s\p{Pd}−~・(),、\p{Cf}\p{Variation_Selector}]/u;
const words = v.pipe(
  v.string(),
  v.minLength(1),
  v.maxLength(256),
  v.check((text) => text.isWellFormed() && searched.test(text.normalize("NFKC"))),
);
const oneOrMore = v.union([words, v.pipe(v.array(words), v.minLength(1), v.maxLength(10))]);
const field = v.pipe(
  v.strictObject({
    name: oneOrMore,
    match: v.optional(v.picklist(["present", "missing", "any"])),
    value: v.optional(v.union([v.boolean(), oneOrMore])),
  }),
  v.check(({ match, value }) => value === undefined || (match ?? "present") === "present"),
);

export const kinds = [
  "login",
  "note",
  "card",
  "identity",
  "sshKey",
  "bankAccount",
  "driversLicense",
  "passport",
];
export const maxRows = 500;
export const filterEntries = {
  query: v.optional(oneOrMore),
  queryMode: v.optional(v.picklist(["literal", "allTerms"])),
  fields: v.optional(v.pipe(v.array(field), v.minLength(1), v.maxLength(5))),
  favorite: v.optional(v.boolean()),
  folderId: v.optional(v.nullable(uuid)),
  state: v.optional(v.picklist(["active", "archived", "trash", "all"])),
  kind: v.optional(v.picklist(kinds)),
  limit: v.optional(v.pipe(v.number(), v.integer(), v.minValue(1), v.maxValue(maxRows))),
};
// Searching for all terms of nothing would match every item.
export const hasTerms = v.check(
  ({ query, queryMode }) => queryMode !== "allTerms" || query !== undefined,
);
export const searchFilter = v.pipe(v.strictObject(filterEntries), hasTerms);
