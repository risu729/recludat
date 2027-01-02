import assert from "node:assert/strict";
import { test } from "node:test";
import * as v from "valibot";
import { searchFilter } from "../workers/filter.mjs";

// What a search finds is tested in crates/recludat-core.
test("Requests that cannot mean anything are refused", () => {
  for (const filter of [
    { query: "" },
    { query: " 　\t" },
    { query: "-" },
    { query: "・\u200b\ufe0f" },
    { query: "\ud83d" },
    { query: [] },
    { query: ["京都", " "] },
    { query: Array.from({ length: 11 }, () => "a") },
    { queryMode: "allTerms" },
    { fields: [] },
    { fields: [{}] },
    { fields: [{ name: " " }] },
    { fields: [{ name: "住所", match: "missing", value: "京都" }] },
    { fields: [{ name: "住所", match: "any", value: "京都" }] },
    { fields: [{ name: "住所", hidden: true }] },
    { limit: 0 },
    { limit: 501 },
  ])
    assert.ok(!v.safeParse(searchFilter, filter).success, JSON.stringify(filter));
});
