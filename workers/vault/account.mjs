import { unseal } from "../protection.mjs";
import { check, exact, sameStamp, fingerprint, parse } from "../wire.mjs";
import { binding, connectionId, live } from "../ticket.mjs";
import { manage } from "./management.mjs";
import { openVerified, validateRecord } from "./operations.mjs";

function admit(enrollment, ticket) {
  exact(enrollment, ["metadata", "email", "profile", "userKey"]);
  const { metadata, profile, userKey } = enrollment;
  exact(metadata, ["userId", "connectionId", "accountVersion", "securityVersion"]);
  exact(profile, ["connectionId", "environment"]);
  exact(profile.environment, ["kind", "region"]);
  check(profile.connectionId === connectionId && metadata.connectionId === connectionId);
  check(
    profile.environment.kind === "cloud" &&
      profile.environment.region === (ticket.server === "cloud-us" ? "us" : "eu"),
  );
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
async function verify(source, openSnapshot, id, value, ciphertext) {
  const record = asRecord({ id, value });
  validateRecord(record, connectionId);
  const { provider, data } = await openVerified(openSnapshot, record, ciphertext, {
    op: "verify-management",
  });
  try {
    check(provider.securityVersion === record.enrollment.metadata.securityVersion);
  } finally {
    provider.close();
  }
  const account = await accountDigest(data);
  check((await source.confirm(id, record.digest)) === true);
  return account;
}

export async function activate(store, source, openSnapshot, id, payload) {
  const prior = await store.load();
  check(prior.phase === "pending" && prior.id === id);
  const { ticket, privateKey } = prior.value;
  live(ticket, id);
  const content = await unseal(privateKey, "vault", binding(ticket, "stage"), payload);
  exact(content, ["enrollment", "digest"]);
  admit(content.enrollment, ticket);
  const value = { ...content, snapshotId: crypto.randomUUID() };
  const ciphertext = await source.pull(id);
  const account = await verify(source, openSnapshot, id, value, ciphertext);
  live(ticket, id);
  await store.swap(prior, "active", { ...value, account });
  return true;
}

async function advance(store, source, openSnapshot, prior, ciphertext) {
  const digest = await fingerprint(ciphertext);
  if (digest === prior.value.digest) return prior;
  const { id } = prior;
  const data = parse(ciphertext, 16 * 1024 * 1024);
  if ((await accountDigest(data)) !== prior.value.account) {
    // Drop the key instead of letting a rollback re-enable this account.
    await store.swap(prior, "active", { disabled: true });
    throw new Error("unavailable");
  }
  const next = { ...prior.value, digest, snapshotId: crypto.randomUUID() };
  check((await verify(source, openSnapshot, id, next, ciphertext)) === next.account);
  // A fresh ID on every change invalidates handles even after A -> B -> A.
  return await store.swap(prior, "active", next);
}

export async function readAccount(store, source, openSnapshot, request) {
  const starting = await store.load();
  check(starting.phase === "active" && starting.value.enrollment);
  const { id } = starting;
  // Only the bound Sync service can fetch a fresh account directly from
  // the fixed provider. Never use a digest or ciphertext from the MCP caller.
  const ciphertext = await source.pull(id);
  check(store.status().id === id);
  const selected = await advance(store, source, openSnapshot, starting, ciphertext);
  const record = asRecord(selected);
  const control = {
    current(connection) {
      check(connection === connectionId);
      return { ...record, ciphertext };
    },
    async confirm(connection, stamp, digest) {
      check(connection === connectionId && record.digest === digest);
      sameStamp(stamp, record);
      check((await source.confirm(id, digest)) === true);
      const current = await store.load();
      return (
        current.id === id && current.phase === "active" && current.version === selected.version
      );
    },
  };
  return await manage(control, openSnapshot, connectionId, request);
}
