// The values of cards and identities that Pateat fills. The pinned Bitwarden
// SDK writes the items, in both item formats.
import assert from "node:assert/strict";
import { test } from "node:test";
import { setupSnapshot } from "./managed.mjs";
import { compare, sdkOf } from "./setup.mjs";

const card = {
  cardholderName: "Synthetic Holder",
  brand: "Visa",
  number: "4111111111111111",
  expMonth: "7",
  expYear: "2031",
  code: "123",
};
const identity = {
  title: "Mx",
  firstName: "Synthetic",
  lastName: "Person",
  address1: "1 Example Street",
  email: "person@example.test",
  phone: "09000001234",
  ssn: "000-00-0000",
};
const birthday = { name: "Birthday", value: "2000-02-28", type: 0 };
// The secret of the examples in RFC 6238.
const seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"; // betterleaks:allow synthetic test vector
const custom = [
  birthday,
  { name: "Seed", value: seed, type: 1 },
  { name: "Agreed", value: "true", type: 2 },
  { name: "Linked", value: null, type: 3, linkedId: 303 },
];
const identityFields = Object.keys(identity).filter((name) => name !== "phone");

// Items: a card, an identity, a secure note, a card without a code, an
// archived card, a deleted identity and the fixture's login.
async function account(name, { prepared, enrollment }, t, adjust = () => {}) {
  const sdk = await sdkOf(t, prepared, enrollment);
  const [template] = prepared.ciphers;
  const kinds = [
    { type: 3, card },
    { type: 4, identity },
    { type: 2, secureNote: { type: 0 } },
    { type: 3, card: { ...card, code: undefined } },
    { type: 3, card, archivedDate: template.revisionDate },
    { type: 4, identity, deletedDate: template.revisionDate },
  ];
  const ciphers = [];
  for (const [index, { archivedDate, deletedDate, ...kind }] of kinds.entries()) {
    const { cipher } = await sdk.encrypt({
      id: template.id,
      collectionIds: [],
      name: "Sample",
      fields: custom,
      favorite: false,
      reprompt: 0,
      organizationUseTotp: false,
      edit: true,
      viewPassword: true,
      creationDate: template.creationDate,
      revisionDate: template.revisionDate,
      ...kind,
    });
    const { type, key, name: title, notes, data, fields } = cipher;
    const own = { card: cipher.card, identity: cipher.identity, secureNote: cipher.secureNote };
    ciphers.push({
      ...template,
      login: null,
      passwordHistory: null,
      ...JSON.parse(
        JSON.stringify({ type, key, name: title, notes, data, fields, ...own }, (_, value) =>
          value === undefined ? null : value,
        ),
      ),
      id: `40000000-0000-4000-8000-00000000010${index}`,
      archivedDate: archivedDate ?? null,
      deletedDate: deletedDate ?? null,
    });
  }
  assert.equal(Boolean(ciphers[0].data), name === "v2");
  ciphers.push(...structuredClone(prepared.ciphers));
  adjust(ciphers);
  const mock = await setupSnapshot({ ...prepared, ciphers }, enrollment);
  assert.equal(await mock.stage(), true);
  const catalog = await mock.client.catalog();
  const read = async (index, slot, code = false) =>
    mock.client.field(catalog, catalog.items.at(index).id, slot, code);
  return { catalog, read };
}

for (const name of ["v1", "v2"]) {
  test(`A card and an identity release only what Pateat fills: ${name}`, (t) =>
    compare(name, async (fixture) => {
      const { catalog, read } = await account(name, fixture, t);
      assert.deepEqual(
        catalog.items.slice(0, 6).map(({ type, inactive }) => [type, inactive]),
        [
          [3, false],
          [4, false],
          [2, false],
          [3, false],
          [3, true],
          [4, true],
        ],
      );
      const cardSlots = Object.keys(card).map((key) => "card." + key);
      const noCode = cardSlots.filter((slot) => slot !== "card.code");
      // The catalog names the own fields with a value, but no value. A note
      // and a login have no such list.
      assert.deepEqual(
        catalog.items.map(({ filled }) => filled?.toSorted()),
        [
          cardSlots.toSorted(),
          ["identity.phone"],
          undefined,
          noCode.toSorted(),
          cardSlots.toSorted(),
          ["identity.phone"],
          ...fixture.prepared.ciphers.map(() => undefined),
        ],
      );
      const listed = JSON.stringify(catalog);
      for (const value of [card.number, card.cardholderName, identity.phone, birthday.value])
        assert.equal(listed.includes(value), false);
      for (const [key, value] of Object.entries(card)) {
        assert.deepEqual(await read(0, "card." + key), { kind: "text", value });
      }
      assert.deepEqual(await read(1, "identity.phone"), { kind: "text", value: identity.phone });
      for (const index of [0, 1]) {
        const text = { kind: "text", value: birthday.value };
        assert.deepEqual(await read(index, "custom.0"), text);
        // A seed leaves only as a code, and the host resolves a linked field.
        await assert.rejects(read(index, "custom.1"));
        assert.equal((await read(index, "custom.1", true)).kind, "otp");
        assert.deepEqual(await read(index, "custom.2"), { kind: "boolean", checked: true });
        await assert.rejects(read(index, "custom.3"));
      }
      for (const [index, slot, code] of [
        ...identityFields.map((key) => [1, "identity." + key]),
        [0, "identity.phone"],
        [1, "card.number"],
        [0, "login.password"],
        [1, "login.username"],
        [0, "login.totp-code", true],
        [0, "card.number", true],
        [0, "card.pin"],
        // A secure note releases nothing, and an empty value is no value.
        [2, "custom.0"],
        [2, "card.number"],
        [3, "card.code"],
        // An archived or a deleted item releases nothing.
        [4, "card.number"],
        [4, "custom.0"],
        [5, "identity.phone"],
        // Nor does a login.
        [6, "card.number"],
        [6, "identity.phone"],
      ])
        await assert.rejects(read(index, slot, code), undefined, `${index} ${slot}`);
    }));
}

test("An item whose content is not of its own type releases nothing", (t) =>
  compare("v1", async (fixture) => {
    const { catalog, read } = await account("v1", fixture, t, (ciphers) => {
      const [first, second, note] = ciphers;
      first.type = 4;
      second.type = 3;
      note.type = 3;
      ciphers.at(-1).type = 3;
    });
    for (const index of [0, 1, 2, -1]) assert.deepEqual(catalog.items.at(index).filled, []);
    for (const [index, slot] of [
      [0, "card.number"],
      [0, "identity.phone"],
      [0, "custom.0"],
      [1, "identity.phone"],
      [1, "custom.0"],
      [2, "custom.0"],
      [-1, "login.username"],
      [-1, "login.password"],
    ])
      await assert.rejects(read(index, slot), undefined, `${index} ${slot}`);
  }));
