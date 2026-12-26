import { unseal } from "../protection.mjs";
import {
  check,
  exact,
  sameStamp,
  serverEnvironment,
  stampOf,
  fingerprint,
  parse,
  step,
  unavailable,
} from "../wire.mjs";
import { binding, connectionId, generation, live } from "../ticket.mjs";
import { manage } from "./management.mjs";
import { catalogInput, openVerified, validateRecord } from "./operations.mjs";

function admit(enrollment, ticket) {
  exact(enrollment, ["metadata", "email", "profile", "userKey"]);
  const { metadata, profile, userKey } = enrollment;
  exact(metadata, ["userId", "connectionId", "accountVersion", "securityVersion"]);
  exact(profile, ["connectionId", "environment"]);
  const environment = serverEnvironment(ticket.server);
  exact(profile.environment, Object.keys(environment));
  check(profile.connectionId === connectionId && metadata.connectionId === connectionId);
  for (const name in environment) check(profile.environment[name] === environment[name]);
  check(typeof enrollment.email === "string" && enrollment.email.length <= 320);
  check(typeof userKey === "string" && userKey.length > 0 && userKey.length <= 4096);
  check(
    ["v1", "v2"].includes(metadata.accountVersion) && [1, 2].includes(metadata.securityVersion),
  );
}

function asRecord({ id, value: { digest, enrollment, snapshotId } }) {
  return {
    connectionId,
    userId: enrollment.metadata.userId,
    enrollment,
    active: true,
    keyGeneration: id,
    snapshotId,
    digest,
  };
}

// The owner's initial full digest pins a verified starting point. Later
// changes cannot swap accounts, KDF settings, key sets or security floors.
async function accountDigest(data) {
  const {
    binding,
    accountCryptographicState,
    kdf,
    masterPasswordUnlock,
    organizationKeys,
    minimumSecurityVersion,
  } = data;
  return await fingerprint(
    JSON.stringify([
      "account-v1",
      binding,
      accountCryptographicState,
      kdf,
      masterPasswordUnlock,
      organizationKeys,
      minimumSecurityVersion,
    ]),
  );
}
// A source without versions returns a string. Allow that only for an
// unversioned enrollment without a managed caller. Once pinned, every
// subsequent read must confirm the same protocol.
async function pullSource(source, id, pinned) {
  const current = await source.pull(id, "snapshot-v1");
  if (typeof current === "string") {
    check(!pinned);
    return { ciphertext: current };
  }
  exact(current, ["ciphertext", "sourceId"]);
  generation(current.sourceId);
  return current;
}

async function confirmSource(source, id, digest, sourceId) {
  if (sourceId === undefined) check((await source.confirm(id, digest)) === true);
  else check((await source.confirm(id, digest, sourceId)) === sourceId);
}

async function verify(source, openSnapshot, id, value, ciphertext, collect = false) {
  const record = asRecord({ id, value });
  validateRecord(record, connectionId);
  const selection = collect ? undefined : { op: "verify-management" };
  const { provider, data } = await openVerified(openSnapshot, record, ciphertext, selection);
  let listing;
  try {
    check(provider.securityVersion === record.enrollment.metadata.securityVersion);
    if (collect) listing = catalogInput(provider, data);
  } finally {
    provider.close();
  }
  const account = await accountDigest(data);
  await step("confirm", () => confirmSource(source, id, record.digest, value.sourceId));
  return { account, listing };
}

export async function activate(store, source, openSnapshot, id, payload) {
  const prior = await store.load();
  check(prior.phase === "pending" && prior.id === id);
  const { ticket, privateKey } = prior.value;
  live(ticket, id);
  const content = await unseal(privateKey, "vault", binding(ticket, "stage"), payload);
  exact(content, ["enrollment", "digest"]);
  admit(content.enrollment, ticket);
  const { ciphertext, sourceId } = await step("sync", () => pullSource(source, id, false));
  const value = { ...content, snapshotId: crypto.randomUUID() };
  if (sourceId !== undefined) value.sourceId = sourceId;
  const { account } = await verify(source, openSnapshot, id, value, ciphertext);
  live(ticket, id);
  await store.swap(prior, "active", { ...value, account });
  return true;
}

async function advance(store, source, openSnapshot, prior, incoming, catalog) {
  const { ciphertext, sourceId } = incoming;
  const digest = await fingerprint(ciphertext);
  if (sourceId === prior.value.sourceId) {
    if (digest === prior.value.digest) return { selected: prior };
    check(sourceId === undefined);
  }
  const { id } = prior;
  const data = parse(ciphertext, 16 * 1024 * 1024);
  if ((await accountDigest(data)) !== prior.value.account) {
    // Drop the key instead of letting a rollback re-enable this account.
    await store.swap(prior, "active", { disabled: true });
    throw unavailable("another account or key");
  }
  const next = { ...prior.value, digest, snapshotId: crypto.randomUUID() };
  if (sourceId !== undefined) next.sourceId = sourceId;
  // Only a complete account can supply Pateat metadata. Still retire the
  // old generation on an ordinary edit that adds an unsupported item.
  const collect = catalog && data.unavailableItems.length === 0;
  const { account, listing } = await verify(source, openSnapshot, id, next, ciphertext, collect);
  check(account === next.account);
  // Publish before encoding. Even if a new item cannot fit a page, an
  // observed A -> B -> A must never revive an old selection.
  const selected = await store.swap(prior, "active", next);
  check(!catalog || listing);
  return { selected, listing };
}

// Internal only. The managed host must pin the authenticated account and
// enrollment independently of request arguments. Management never opts in.
export async function freshAccount(store, source, openSnapshot, session, catalog = false) {
  const starting = await store.load();
  check(starting.phase === "active" && starting.value.enrollment, "not connected");
  const { id } = starting;
  if (session) {
    check(session.connectionId === connectionId && session.keyGeneration === id);
    check(session.userId === starting.value.enrollment.metadata.userId);
  }
  check(!catalog || session);
  // Only the bound Sync service can fetch a fresh account directly from
  // the fixed provider. Never use a digest or ciphertext from the MCP caller.
  const pinned = Object.hasOwn(starting.value, "sourceId");
  if (pinned) generation(starting.value.sourceId);
  const incoming = await step("sync", () => pullSource(source, id, pinned || session));
  check(store.status().id === id, "connection changed");
  const { selected, listing } = await advance(
    store,
    source,
    openSnapshot,
    starting,
    incoming,
    catalog,
  );
  // A scan confirms for as long as it runs. Until release() its control also
  // holds the enrollment and the ciphertext. Keep both out of confirm().
  let record = { ...asRecord(selected), ciphertext: incoming.ciphertext };
  const { digest: expected } = record;
  const held = stampOf(record);
  const { version } = selected;
  const { sourceId } = selected.value;
  const control = {
    current(connection) {
      check(connection === connectionId && record !== null);
      return { ...record };
    },
    release() {
      record = null;
    },
    async confirm(connection, stamp, digest) {
      check(connection === connectionId && expected === digest);
      sameStamp(stamp, held);
      await step("confirm", () => confirmSource(source, id, digest, sourceId));
      const current = await store.load();
      return current.id === id && current.phase === "active" && current.version === version;
    },
  };
  return { control, listing, sourceId };
}

// Give an unchanged account a new snapshot ID. Older handles stop working.
export async function renewSnapshot(store, id) {
  const prior = await store.load();
  check(prior.phase === "active" && prior.id === id && prior.value.enrollment);
  const snapshotId = crypto.randomUUID();
  await store.swap(prior, "active", { ...prior.value, snapshotId });
  return { keyGeneration: id, snapshotId };
}

export async function readAccount(store, source, openSnapshot, request) {
  const { control } = await freshAccount(store, source, openSnapshot);
  return await manage(control, openSnapshot, connectionId, request);
}
