import { test } from "node:test";
import assert from "node:assert/strict";
import { isDeepStrictEqual } from "node:util";
import { accountProfile } from "pateat/packages/bitwarden/src/__fixtures__/account";
import { v1Email } from "pateat/packages/bitwarden/src/__fixtures__/crypto";
import { parsePasswordTokenOutcome } from "pateat/packages/bitwarden/src/auth-models";
import { matchBitwardenLoginUris } from "pateat/packages/bitwarden/src/uri";
import { openSnapshot } from "../.build/bw_client.js";
import { orderPrepared } from "../enrollment/provider-order.mjs";
import { prepareAccount } from "../enrollment/provider-session.mjs";
import { refreshProvider } from "../enrollment/provider-sync.mjs";
import { openProvider } from "../workers/provider.mjs";
import { connectionId } from "../workers/ticket.mjs";
import { fingerprint } from "../workers/wire.mjs";
import { prepare, rawFixture, requireOk } from "./fixtures.mjs";
import { compare } from "./setup.mjs";

function map(raw) {
  return prepareAccount(
    { profile: { ...accountProfile, connectionId }, email: v1Email },
    parsePasswordTokenOutcome(raw.token, 200),
    raw.sync,
  );
}

function id(index) {
  return "30000000-0000-4000-8000-" + String(index).padStart(12, "0");
}

test("Provider row permutations leave enrolled bytes stable without merging equivalent groups", async () => {
  const raw = rawFixture("org");
  const { sync, token } = raw;
  const item = sync.ciphers[0];
  const { organizationId, name, revisionDate } = item;
  sync.profile.organizations.push({ ...sync.profile.organizations[0], id: id(2) });
  sync.folders = [6, 4].map((n) => ({ id: id(n), name, revisionDate }));
  sync.collections = [9, 8].map((n) => ({ id: id(n), name, organizationId }));
  item.collectionIds = sync.collections.map((value) => value.id);
  sync.ciphers.push({ ...structuredClone(item), id: id(3) });
  sync.ciphers.push({ id: id(5), type: 5 }, { id: id(1), type: 11 });
  sync.domains = {
    equivalentDomains: [
      ["b.test", "c.test"],
      ["b.test", "a.test", "a.test"],
      ["b.test", "c.test"],
    ],
    globalEquivalentDomains: [],
  };
  const first = map(raw);
  const bytes = JSON.stringify(first);
  const baselineContext = prepare(raw).uriMatchContext;
  assert.ok(
    isDeepStrictEqual(first.uriMatchContext.equivalentDomains, [
      ["a.test", "a.test", "b.test"],
      ["b.test", "c.test"],
      ["b.test", "c.test"],
    ]),
  );
  const match = (context) =>
    requireOk(
      matchBitwardenLoginUris(
        [
          { uri: "https://b.test", match: 0 },
          { uri: "https://c.test", match: 0 },
        ],
        "https://a.test",
        { context },
      ),
    );
  assert.ok(isDeepStrictEqual(match(first.uriMatchContext), match(baselineContext)));
  assert.ok(
    isDeepStrictEqual(
      match(first.uriMatchContext).matches.map((row) => row.uriIndex),
      [0],
    ),
  );
  sync.profile.organizations.reverse();
  sync.folders.reverse();
  sync.collections.reverse();
  sync.ciphers.reverse();
  for (const cipher of sync.ciphers) cipher.collectionIds?.reverse();
  sync.domains.equivalentDomains.reverse();
  for (const group of sync.domains.equivalentDomains) group.reverse();
  const read = await refreshProvider(
    {
      ...first.binding,
      kdf: first.kdf,
      minimumSecurityVersion: first.minimumSecurityVersion,
      deviceIdentifier: crypto.randomUUID(),
      accessToken: token.access_token,
      refreshToken: token.refresh_token,
      expiresAt: Date.now() + 600_000,
    },
    { fetch: async () => Response.json(sync) },
  );
  assert.ok(JSON.stringify(read.prepared) === bytes);
  assert.ok(JSON.stringify(map(raw)) === bytes);
  sync.collections[0].hidePasswords = true;
  assert.ok(JSON.stringify(map(raw)) !== bytes);
});

test("Only set-like ordering is normalized; ordered fields and encrypted blob text remain exact", () => {
  const raw = rawFixture("multiple");
  const first = prepare(raw);
  const item = first.ciphers[0];
  const other = first.ciphers[1].login.password;
  item.login.uris.push({ uri: other, match: 0 });
  item.passwordHistory = [other, item.login.password].map((password) => ({
    password,
    lastUsedDate: item.revisionDate,
  }));
  item.attachments = [2, 1].map((n) => ({ id: id(n), fileName: item.name }));
  first.uriMatchContext.equivalentDomains = "unavailable";
  const before = JSON.stringify(first);
  const ordered = orderPrepared(first);
  assert.ok(JSON.stringify(first) === before);
  const mapped = ordered.ciphers.find((row) => row.id === item.id);
  assert.ok(isDeepStrictEqual(mapped, item));
  assert.equal(ordered.uriMatchContext.equivalentDomains, "unavailable");
  for (const change of [
    (row) => row.fields.reverse(),
    (row) => row.login.uris.reverse(),
    (row) => row.passwordHistory.reverse(),
    (row) => row.attachments.reverse(),
    (row) => {
      row.revisionDate = row.revisionDate.replace("Z", "0Z");
    },
    (row) => {
      row.favorite = !row.favorite;
    },
  ]) {
    const changed = structuredClone(first);
    change(changed.ciphers[0]);
    assert.ok(JSON.stringify(orderPrepared(changed)) !== JSON.stringify(ordered));
  }
  const v2 = rawFixture("v2");
  const previous = JSON.stringify(map(v2));
  const cipher = v2.sync.ciphers[0];
  cipher.data = JSON.stringify(JSON.parse(cipher.data), null, 1);
  const updated = map(v2);
  assert.ok(updated.ciphers[0].data === cipher.data);
  assert.ok(previous !== JSON.stringify(updated));
});

test("Vault opens and presents exactly the snapshot order covered by the owner's digest", () =>
  compare("multiple", async ({ enrollment }) => {
    const raw = rawFixture("multiple");
    const first = map(raw);
    const digest = await fingerprint(JSON.stringify(first));
    const expected = first.ciphers.map((item) => item.id);
    raw.sync.ciphers.reverse();
    const second = map(raw);
    assert.equal(await fingerprint(JSON.stringify(second)), digest);
    const selection = { op: "search", offset: 0, filter: {} };
    const provider = await openProvider(openSnapshot, second, enrollment, selection);
    try {
      assert.ok(
        isDeepStrictEqual(
          provider.items.map((item) => item.id),
          expected,
        ),
      );
    } finally {
      provider.close();
    }
    second.ciphers.reverse();
    assert.notEqual(await fingerprint(JSON.stringify(second)), digest);
  }));
