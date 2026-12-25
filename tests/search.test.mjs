import assert from "node:assert/strict";
import { test } from "node:test";
import * as v from "valibot";
import { searchFilter } from "../workers/filter.mjs";
import { finder, sameSpelling, spellings } from "../workers/spelling.mjs";
import { search } from "../workers/vault/search.mjs";

const ids = (index) => "90000000-0000-4000-8000-" + String(index).padStart(12, "0");
function item(index, patch = {}) {
  return {
    id: ids(index),
    name: "Service " + index,
    type: 1,
    folderId: null,
    organizationId: null,
    collectionIds: [],
    favorite: false,
    revisionDate: "2026-12-17T00:00:00Z",
    archived: false,
    deleted: false,
    username: null,
    uris: [],
    hasTotp: false,
    cardNumber: null,
    notes: null,
    fields: [],
    card: null,
    identity: null,
    passkeys: [],
    totp: null,
    ...patch,
  };
}
const field = (name, value, type = "text") => ({ type, name, value });
const find = (items, filter) => search(items, v.parse(searchFilter, filter));
const found = (items, filter) => find(items, filter).rows.map((row) => row.id);

test("Spelling differences of the same text match", () => {
  const holds = (text, term) => finder(term)(spellings(text));
  for (const [text, term] of [
    ["京都市", "京都"],
    ["東京都", "京都"],
    ["Ｋｙｏｔｏ", "kyoto"],
    ["きょうと", "キョウト"],
    ["ｷｮｳﾄ", "きょうと"],
    ["サーバー", "サーバ"],
    ["090-1234-5678", "09012345678"],
    ["09012345678", "０９０−１２３４−５６７８"],
    ["(075) 123 4567", "075-123-4567"],
    ["1丁目2番3号", "1-2-3"],
    ["本町1-2-3", "本町一丁目2番3号"],
    ["本町1ー2ー3", "1丁目2番地の3"],
    ["本町十二丁目3", "12-3"],
    ["本町二十丁目", "20丁目"],
    ["霞ヶ関", "霞が関"],
    ["霞ケ関", "霞ヶ関"],
    ["髙橋", "高橋"],
    ["渡邉", "渡辺"],
    ["㈱例", "(株)例"],
    ["中央区1-2-3 ABCビル501", "中央区1丁目2番3号 ABCビル501号室"],
    ["中央区1丁目2番3号 ABCビル501", "中央区1-2-3 ABCビル501"],
    ["本町1-2-3-101", "本町1丁目2番3号101号室"],
    ["中央区1-2-3 501", "中央区1丁目2番3号501号室"],
    ["本町二丁目三番十四号", "本町2-3-14"],
    ["本町1-2-3", "本町1丁目"],
    ["本町1丁目", "本町1丁目"],
    ["本町12-3", "本町12番の3"],
    ["桜ヶ丘", "桜ヶ"],
    ["3ヶ月", "3か月"],
    ["葛\u{e0100}城市", "葛城市"],
    ["サーバールーム", "サーバー"],
    ["メールアドレス", "メール"],
    ["1,234円", "1234"],
    ["e-mail", "email"],
    // The surroundings of a word change its usual spelling.
    ["パスキー", "キー"],
    ["パークタワー12階", "タワー"],
    ["ABCビル201号室", "201号"],
    ["本町12番3号", "本町12番"],
    ["本町1-2-3 5号棟", "5号棟"],
    ["霞ヶ関", "ヶ関"],
    ["ヒルズタワー", "ヒルズ タワー"],
    ["つつじヶ丘", "つつじが丘"],
    ["つつじケ丘", "つつじヶ丘"],
    ["ユーカリヶ丘", "ユーカリが丘"],
    ["三ヶ月", "三か月"],
    ["本町488", "本町488番地"],
    ["+81 90-1234-5678", "090-1234-5678"],
    ["+81 (0)90-1234-5678", "09012345678"],
    ["서울 특별시", "서울특별시"],
  ])
    assert.ok(holds(text, term), text + " / " + term);
  for (const [text, term] of [
    ["京都", "東京都"],
    ["1-2-3", "1-3"],
    // A chome alone is not any number that contains its digit.
    ["2-1", "1丁目"],
    ["本町11-2", "1丁目"],
    ["21番", "1丁目2"],
    // The hyphens of a short number matter.
    ["090-1234-5678", "1-2-3"],
    ["9123456", "1-2-3"],
    ["1-23", "12-3"],
    ["1-2-3", "123"],
    // A long vowel mark distinguishes words.
    ["契約をやめる", "メール"],
    ["届くかどうか確認", "カード"],
    ["きょうと", "キー"],
    ["ビール", "ビル"],
  ])
    assert.ok(!holds(text, term), text + " / " + term);
  assert.ok(sameSpelling("ＴＥＬ", "tel"));
  assert.ok(sameSpelling("セキュリティ キー", "セキュリティキー"));
  assert.ok(!sameSpelling("電話番号", "電話"));
});

test("Every part of a text finds it", () => {
  for (const text of [
    "〒604-8571 京都市中京区寺町通御池上る上本能寺前町488番地",
    "渋谷区桜ヶ丘町1丁目12番3号 パークタワー1205号室",
    "髙橋 花子 +81 90-1234-5678",
    "https://shop.example.test/a-b/12-3?x=1",
  ]) {
    const forms = spellings(text);
    for (let start = 0; start < text.length; start += 1) {
      for (let end = start + 1; end <= text.length; end += 1) {
        const part = text.slice(start, end);
        if (spellings(part).every(Boolean)) assert.ok(finder(part)(forms), text + " / " + part);
      }
    }
  }
});

test("One query covers every readable value and names where it was found", () => {
  const rows = [
    item(1, { fields: [field("住所", "京都市"), field("Region", "west")] }),
    item(2, { notes: "first line\nsent to 京都 office\nlast" }),
    item(3, { uris: [{ uri: "https://shop.example.test/area?place=京都", match: 0 }] }),
    item(4, { type: 4, identity: { city: "京都市", state: null } }),
    item(5, { type: 3, card: { cardholderName: "京都 花子", brand: null } }),
    item(6, {
      passkeys: [{ rpId: "example.test", rpName: "京都", userName: null, userDisplayName: null }],
    }),
    item(7, { name: "京都銀行" }),
    item(8, { fields: [field("京都", true, "boolean")] }),
    item(9, { name: "Other", fields: [field(null, "大阪")] }),
  ];
  const { rows: hits, scanned } = find(rows, { query: "京都" });
  assert.equal(scanned, rows.length);
  assert.deepEqual(
    hits.map(({ matches }) => matches),
    [
      [{ in: "field", name: "住所", value: "京都市" }],
      [{ in: "notes", name: null, value: "sent to 京都 office" }],
      [{ in: "uri", name: null, value: "https://shop.example.test/area?place=京都" }],
      [{ in: "identity", name: "city", value: "京都市" }],
      [{ in: "card", name: "cardholderName", value: "京都 花子" }],
      [{ in: "passkey", name: "rpName", value: "京都" }],
      [],
      [{ in: "field", name: "京都", value: true }],
    ],
  );
  // A list finds any of its spellings.
  assert.deepEqual(found(rows, { query: ["大阪", "west"] }), [ids(1), ids(9)]);
  // All terms may occur in different values, but one term stays in one value.
  assert.deepEqual(found(rows, { queryMode: "allTerms", query: "west 京都" }), [ids(1)]);
  assert.deepEqual(found(rows, { query: "west 京都" }), []);
  assert.deepEqual(found(rows, { query: "line sent" }), []);
  // Each term shows a place before one term fills the list.
  const busy = item(1, {
    fields: Array.from({ length: 6 }, (_, at) => field("F" + at, "京都")),
    notes: "tel 075",
  });
  const [{ matches }] = find([busy], { queryMode: "allTerms", query: "京都 075" }).rows;
  assert.deepEqual([matches.length, matches[1].in], [5, "notes"]);
  // The host is in the row already. A scheme is no reason for a match.
  assert.deepEqual(find(rows, { query: "shop.example" }).rows[0].matches, []);
  assert.deepEqual(found(rows, { query: "https" }), []);
});

test("Field filters list values and items without the field", () => {
  const rows = [
    item(1, { fields: [field("住所", "京都市"), field("電話", "090-1234-5678")] }),
    item(2, { fields: [field("住 所", "東京都"), field("住所", "大阪")] }),
    item(3, { fields: [field("旧住所", "京都")] }),
    item(4, { fields: [field(null, "京都"), field("確認済み", true, "boolean")] }),
    item(5, { fields: [field("確認済み", null, "boolean")] }),
  ];
  const fields = (...filters) => ({ fields: filters });
  const shown = find(rows, fields({ name: "住所", value: "京都" })).rows;
  assert.deepEqual(
    shown.map((row) => [row.id, row.fields]),
    [
      [ids(1), [field("住所", "京都市")]],
      [ids(2), [field("住 所", "東京都")]],
    ],
  );
  assert.deepEqual(found(rows, fields({ name: "住所" })), [ids(1), ids(2)]);
  const missing = find(rows, fields({ name: "住所", match: "missing" })).rows;
  assert.deepEqual(
    missing.map((row) => [row.id, row.fields]),
    [3, 4, 5].map((index) => [ids(index), []]),
  );
  const all = find(rows, fields({ name: ["住所", "旧住所"], match: "any" })).rows;
  assert.deepEqual(
    all.map((row) => row.fields.length),
    [1, 2, 1, 0, 0],
  );
  assert.deepEqual(found(rows, fields({ name: "確認済み", value: true })), [ids(4)]);
  assert.deepEqual(found(rows, fields({ name: "確認済み", value: false })), []);
  // A value that cannot be read still means that the field is there.
  assert.deepEqual(found(rows, fields({ name: "確認済み" })), [ids(4), ids(5)]);
  const both = fields(
    { name: "住所", value: ["Kyoto", "京都"] },
    { name: "電話", match: "missing" },
  );
  assert.deepEqual(found(rows, both), [ids(2)]);
  assert.deepEqual(found(rows, { ...both, query: "大阪" }), [ids(2)]);
});

test("Values that get_item withholds cannot influence a search, but their names can", () => {
  const url = new URL("https://example.test/");
  const [name, hidden] = ["owner", "needle"];
  Object.assign(url, { username: name, password: hidden });
  const rows = [
    item(1, { fields: [field("Link", url.href)], uris: [{ uri: url.href, match: null }] }),
    item(2, { fields: [field("Link", "otpauth://totp/a?secret=needle")] }),
    item(3, { uris: [{ uri: "otpauth://totp/a?secret=needle", match: null }] }),
    item(4, { type: 3, cardNumber: { first6: "411111", last4: "9876" } }),
  ];
  for (const filter of [
    { query: "needle" },
    { query: "owner" },
    { query: "9876" },
    { query: "411111" },
    { fields: [{ name: "Link", value: "needle" }] },
  ])
    assert.deepEqual(found(rows, filter), []);
  assert.deepEqual(found(rows, { fields: [{ name: "Link", match: "missing" }] }), [ids(3), ids(4)]);
  const concealed = { type: "text", name: "Link", hidden: { length: null, characters: null } };
  const named = find(rows, { fields: [{ name: "link" }] }).rows;
  assert.deepEqual(
    named.map((row) => row.fields),
    [[concealed], [concealed]],
  );
  assert.deepEqual(find(rows, { query: "example.test" }).rows[0].matches, []);
});

test("A hidden field is found by its name alone and never by its value", () => {
  const hidden = { length: 8, characters: ["digits"] };
  const secret = { type: "hidden", name: "第2パスワード", hidden };
  const rows = [item(1, { fields: [secret] }), item(2)];
  const fields = [{ name: "第２ぱすわーど" }];
  assert.deepEqual(find(rows, { fields }).rows[0].fields, [secret]);
  assert.deepEqual(find(rows, { query: "第2パス" }).rows[0].matches, [
    { in: "field", name: secret.name, hidden },
  ]);
  assert.deepEqual(found(rows, { fields: [{ ...fields[0], match: "missing" }] }), [ids(2)]);
  assert.deepEqual(find(rows, { fields: [{ ...fields[0], match: "any" }] }).rows.length, 2);
  for (const value of ["8", "digits", "1", true, false])
    assert.deepEqual(found(rows, { fields: [{ ...fields[0], value }] }), []);
  for (const query of ["digits", "length"]) assert.deepEqual(found(rows, { query }), []);
});

test("A search returns matches up to its limit and names where to continue", () => {
  const rows = Array.from({ length: 300 }, (_, index) =>
    item(index, { name: index % 2 ? "Odd" : "Even" }),
  );
  assert.equal(find(rows, {}).rows.length, 100);
  const first = find(rows, { query: "odd", limit: 10 });
  assert.equal(first.rows.length, 10);
  // Items between two matches are not scanned again.
  assert.equal(first.scanned, 21);
  // No further call is needed when nothing else matches.
  assert.equal(find(rows, { query: "odd", limit: 150 }).scanned, 300);
  const long = "x".repeat(1000);
  const large = rows.map((row) => ({ ...row, name: long }));
  const page = find(large, { limit: 500 });
  assert.ok(page.rows.length > 100 && page.scanned === page.rows.length);
  assert.ok(JSON.stringify(page.rows).length <= 201 * 1024);
  // One item always fits, or the search could never pass it.
  const wide = "京".repeat(3000);
  const uris = Array.from({ length: 1000 }, (_, at) => `https://${"a".repeat(60)}${at}.test/`);
  const giant = item(1, {
    name: wide,
    username: wide,
    uris,
    fields: Array.from({ length: 30 }, () => field("Memo" + " ".repeat(1000), wide)),
  });
  const [cutRow] = find([giant], { query: "京", fields: [{ name: "Memo" }] }).rows;
  assert.ok(new TextEncoder().encode(JSON.stringify(cutRow)).byteLength < 100 * 1024);
  assert.equal(cutRow.name.length, 1000);
  const [row] = find([item(1, { fields: [field("Memo", long + "tail")] })], {
    query: "tail",
    fields: [{ name: "memo" }],
  }).rows;
  const cut = { name: "Memo", value: "x".repeat(300), truncated: true };
  assert.deepEqual(row.matches, [{ in: "field", ...cut }]);
  assert.deepEqual(row.fields, [{ type: "text", ...cut }]);
});

test("Requests that cannot mean anything are refused", () => {
  for (const filter of [
    { query: "" },
    { query: " 　\t" },
    { query: "-" },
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
