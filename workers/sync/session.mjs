// Provider traffic belongs to Sync alone. AccountStore protects the small
// state transitions below. No snapshot, grant verifier or OTP is persisted.
import { same, tokenClaims } from "../../packages/provider/src/account-response.ts";
import { admitRelayRequest, relayProvider } from "../../enrollment/provider-relay.mjs";
import { prepareAccount, sessionTokens } from "../../enrollment/provider-session.mjs";
import {
  admitProviderSession,
  refreshProvider,
  sendChange,
} from "../../enrollment/provider-sync.mjs";
import { log } from "../log.mjs";
import { unseal } from "../protection.mjs";
import { sealResponse } from "../response-packet.mjs";
import { binding, connectionId, generation, live } from "../ticket.mjs";
import { check, concealed, exact, fingerprint, serverEnvironment, step } from "../wire.mjs";

// How long one request to the provider can hold the account.
const claimMs = 45_000;

async function guarded(run) {
  try {
    return await run();
  } catch (error) {
    throw concealed(error);
  }
}

function profile(ticket) {
  return { connectionId, environment: serverEnvironment(ticket.server) };
}

// The email and server of the active connection, if there is one.
export async function account(store) {
  const { phase, value } = await store.load();
  check(phase === "active");
  const { email, profile } = value.session;
  const { kind, region, baseUrl } = profile.environment;
  return { email, server: kind === "cloud" ? "cloud-" + region : baseUrl };
}

async function pending(store, id) {
  const prior = await store.load();
  check(prior.phase === "pending" && prior.id === id && prior.value.privateKey);
  live(prior.value.ticket, id);
  return prior;
}

function validateStep(flow, request) {
  if (flow.step === "prelogin") {
    check(request.op === "prelogin");
    return;
  }
  if (flow.step === "sync") {
    check(request.op === "sync");
    return;
  }
  check(["password", "mfa", "new-device"].includes(flow.step));
  check(flow.email === request.email);
  if (flow.deviceIdentifier) check(flow.deviceIdentifier === request.deviceIdentifier);
  if (request.op === "send-email") {
    check(flow.step === "mfa" && flow.providers.includes(1) && !flow.emailSent);
    return;
  }
  check(request.op === "password");
  check(Boolean(request.newDeviceOtp) === Boolean(flow.needsDevice));
  check(Boolean(request.twoFactor) === Boolean(flow.providers));
  if (flow.providers) {
    check(flow.providers.includes(request.twoFactor.provider));
    if (flow.provider !== undefined) check(request.twoFactor.provider === flow.provider);
  }
}

async function accepted(ticket, request, outcome) {
  const { email, deviceIdentifier } = request;
  const tokens = sessionTokens(
    outcome.tokens,
    {
      profile: profile(ticket),
      email,
      deviceIdentifier,
      clientId: "web",
    },
    Date.now(),
  );
  check(tokens.refreshToken);
  // Sync has no need to retain the grant's tokens until the owner stages
  // the unlocked account. Legacy sync still needs its numeric KDF settings.
  const legacy = {};
  for (const field of ["Kdf", "KdfIterations", "KdfMemory", "KdfParallelism"]) {
    const value = outcome.encryptedAccount[field];
    if (value != null) {
      check(Number.isSafeInteger(value));
      legacy[field] = value;
    }
  }
  return {
    step: "sync",
    email,
    deviceIdentifier,
    legacy,
    userId: tokenClaims(tokens.accessToken, 0).sub.toLowerCase(),
    expiresAt: tokens.expiresAt,
    access: await fingerprint(tokens.accessToken),
    refresh: await fingerprint(tokens.refreshToken),
  };
}

async function mapped(ticket, flow, request, sync) {
  const { email, userId, deviceIdentifier, expiresAt, access, refresh, legacy } = flow;
  const prepared = prepareAccount(
    { profile: profile(ticket), email, userId },
    {
      kind: "authenticated",
      tokens: { accessToken: request.accessToken, tokenType: "Bearer", expiresIn: 1 },
      encryptedAccount: legacy,
    },
    sync,
  );
  const { accountVersion } = prepared.binding;
  // Only the browser and Vault can verify V2's signed security version.
  // Commit the possible digests here. Vault then verifies the staged one.
  const digests = [await fingerprint(JSON.stringify(prepared))];
  if (accountVersion === "v2")
    digests.push(await fingerprint(JSON.stringify({ ...prepared, minimumSecurityVersion: 2 })));
  return {
    step: "stage",
    email,
    deviceIdentifier,
    expiresAt,
    access,
    refresh,
    userId,
    accountVersion,
    kdf: prepared.kdf,
    digests,
  };
}

async function advance(ticket, flow, request, result) {
  if (request.op === "prelogin") return { step: "password", email: request.email };
  if (request.op === "sync") return mapped(ticket, flow, request, result);
  if (request.op === "send-email") {
    check(result.kind === "sent");
    return { ...flow, emailSent: true };
  }
  const { deviceIdentifier } = request;
  if (result.kind === "mfa-required") {
    check(!flow.providers && result.supportedProviders.length > 0);
    return { ...flow, step: "mfa", deviceIdentifier, providers: result.supportedProviders };
  }
  if (result.kind === "new-device-verification-required") {
    check(!flow.needsDevice && !result.invalidOtp);
    return {
      ...flow,
      step: "new-device",
      deviceIdentifier,
      needsDevice: true,
      ...(request.twoFactor ? { provider: request.twoFactor.provider } : {}),
    };
  }
  check(result.kind === "authenticated");
  return accepted(ticket, request, result);
}

export async function relay(store, id, index, payload) {
  return guarded(async () => {
    const prior = await pending(store, id);
    const { ticket, privateKey, next = 0, flow = { step: "prelogin" } } = prior.value;
    check(Number.isSafeInteger(index) && index >= 0 && index < 7 && index === next);
    const packet = await unseal(privateKey, "sync", binding(ticket, "relay-" + index), payload);
    exact(packet, ["request", "replyKey"]);
    const request = admitRelayRequest(packet.request);
    validateStep(flow, request);
    if (request.op === "sync") {
      check(
        flow.expiresAt > Date.now() && (await fingerprint(request.accessToken)) === flow.access,
      );
    }
    const context = binding(ticket, "response-" + index);
    // Validate the recipient with the same closed codec before any side effect.
    await sealResponse(packet.replyKey, context, null);

    // The durable reservation discards the private key. If the attempt
    // dies here or delivery fails, no actor can replay this provider call.
    const claim = await store.swap(prior, "pending", { ticket, busy: true });
    live(ticket, id);
    const options = {
      server: ticket.server,
      connectionId,
      email: flow.email,
      userId: flow.userId,
      fetch: store.fetch,
    };
    const result = await step(request.op, () => relayProvider(request, options));
    const progress = await advance(ticket, flow, request, result);
    const response = await sealResponse(packet.replyKey, context, result);
    live(ticket, id);
    await store.swap(claim, "pending", { ticket, privateKey, next: index + 1, flow: progress });
    return response;
  });
}

function webSession(input) {
  const session = admitProviderSession(input);
  check(session.profile.connectionId === connectionId);
  check(tokenClaims(session.accessToken, 0).client_id === "web");
  return session;
}

function validDigest(digest) {
  check(typeof digest === "string" && /^[a-f0-9]{64}$/u.test(digest));
}

export async function stage(store, id, payload) {
  return guarded(async () => {
    const prior = await pending(store, id);
    const { ticket, privateKey, flow } = prior.value;
    check(flow.step === "stage");
    const packet = await unseal(privateKey, "sync", binding(ticket, "stage"), payload);
    exact(packet, ["session", "digest"]);
    const { digest } = packet;
    validDigest(digest);
    const session = webSession(packet.session);
    check(same(session.profile, profile(ticket)) && session.email === flow.email);
    check(session.userId === flow.userId && session.deviceIdentifier === flow.deviceIdentifier);
    check(session.accountVersion === flow.accountVersion && same(session.kdf, flow.kdf));
    check(digest === flow.digests[session.minimumSecurityVersion - 1]);
    check((await fingerprint(session.accessToken)) === flow.access);
    check((await fingerprint(session.refreshToken)) === flow.refresh);
    session.expiresAt = Math.min(session.expiresAt, flow.expiresAt);
    check(session.expiresAt > Date.now());
    live(ticket, id);
    await store.swap(prior, "active", { digest, session, ready: true, readUntil: 0 });
    return true;
  });
}

/** The provider's ID of the enrolled user, under which old items are kept. */
export async function owner(store, id) {
  const { value } = await active(store, id);
  return value.session.userId;
}

async function active(store, id) {
  generation(id);
  const record = await store.load();
  check(record.phase === "active" && record.id === id, "not connected");
  // Existing enrollments acquire their first source generation on pull.
  const keys = ["digest", "session", "ready", "readUntil"];
  if (Object.hasOwn(record.value, "sourceId")) {
    keys.push("sourceId");
    generation(record.value.sourceId);
  }
  exact(record.value, keys);
  const { digest, session, ready, readUntil } = record.value;
  validDigest(digest);
  check(typeof ready === "boolean" && Number.isSafeInteger(readUntil) && readUntil >= 0);
  webSession(session);
  return record;
}

export async function confirm(store, id, digest, sourceId) {
  try {
    const { value } = await active(store, id);
    const settled = value.ready && value.readUntil === 0;
    check(settled && value.digest === digest, "account changed or in use");
    if (sourceId === undefined) return true;
    generation(sourceId);
    // A boolean from an older peer can never acknowledge a versioned read.
    return value.sourceId === sourceId ? sourceId : false;
  } catch (error) {
    log("read not confirmed", { error });
    return false;
  }
}

// Whether this enrollment can never read again. Only the owner can then enroll
// anew. Asks the stored state alone, not the provider.
export async function lost(store, id) {
  generation(id);
  const { id: current, phase, value } = await store.load();
  if (current !== id || phase !== "active") return true;
  if (value.session) return false;
  // A refresh may still be running. A record without a deadline is an old one.
  return !(value.rotating === true && value.until > Date.now());
}

export async function pull(store, id, format) {
  return guarded(async () => {
    check(format === undefined || format === "snapshot-v1");
    const prior = await active(store, id);
    const { digest, session, readUntil } = prior.value;
    check(readUntil <= Date.now(), "account in use");
    // After taking over an expired read, its response may have been lost
    // before a digest was committed. Require re-selection on recovery.
    const previous =
      readUntil === 0 && prior.value.sourceId ? prior.value.sourceId : crypto.randomUUID();
    // A read-only claim can be taken over after a crash. Its old holder
    // must win another CAS before refreshing credentials or publishing.
    const reading = (session) => ({
      digest,
      sourceId: previous,
      session,
      ready: false,
      readUntil: Date.now() + claimMs,
    });
    let claim = await store.swap(prior, "active", reading(session));
    const upstream = store.fetch ?? globalThis.fetch.bind(globalThis);
    let received = false;
    try {
      const result = await refreshProvider(session, {
        async fetch(url, init) {
          if (init.method === "POST") {
            // Remove the single-use credential before the grant leaves
            // Sync. An ambiguous refresh can only end in re-enrollment.
            const until = Date.now() + claimMs;
            claim = await store.swap(claim, "active", { digest, rotating: true, until });
          }
          check(!init.signal.aborted);
          const response = await upstream(url, init);
          if (init.method === "GET" && response.status === 200) received = true;
          return response;
        },
        async onRotate(replacement) {
          check(claim.value.rotating === true);
          claim = await store.swap(claim, "active", reading(replacement));
          return true;
        },
      });
      const ciphertext = JSON.stringify(result.prepared);
      // This digest confirms only what Sync just fetched. Vault independently
      // binds the enrolled account and keys and verifies any new generation.
      const current = await fingerprint(ciphertext);
      // Commit a change in Sync before returning anything to Vault. A lost
      // response, rejected publication or overlapping read cannot hide an
      // intervening A -> B -> A. Refreshing a token alone keeps the ID.
      const sourceId = current === digest ? previous : crypto.randomUUID();
      await store.swap(claim, "active", {
        digest: current,
        sourceId,
        session: result.session,
        ready: true,
        readUntil: 0,
      });
      return format === "snapshot-v1" ? { ciphertext, sourceId } : ciphertext;
    } catch (error) {
      // Safe to try a fresh read again. Never restore a spent token, mark
      // an unverified generation current, or undo another actor's revoke.
      if (claim.value.session) {
        // A malformed account response can hide an intervening change.
        // A transient outage before receiving data does not imply an edit.
        const sourceId = received ? crypto.randomUUID() : previous;
        await store.swap(claim, "active", { ...claim.value, sourceId, readUntil: 0 });
      } else {
        // The refresh has failed, and its credential is spent.
        await store.swap(claim, "active", { ...claim.value, until: 0 });
      }
      throw concealed(error);
    }
  });
}

// Send one change for the exact state that Vault has just read. Vault builds
// the request, and the provider module maps it to a fixed route. The result
// says only how the request ended. A fresh read decides what it did. `keep`
// must store the item that a change is about to replace.
export async function submit(store, id, digest, sourceId, change, keep) {
  let claim;
  try {
    const prior = await active(store, id);
    const { session, ready, readUntil } = prior.value;
    generation(sourceId);
    check(ready && readUntil === 0, "account in use");
    const current = prior.value.digest === digest && prior.value.sourceId === sourceId;
    check(current, "account changed");
    // From here on no read of the earlier state can be confirmed. Another
    // read starts only after this one ends or its claim expires.
    claim = await store.swap(prior, "active", {
      digest,
      sourceId,
      session,
      ready: false,
      readUntil: Date.now() + claimMs,
    });
  } catch (error) {
    log("change not sent", { error });
    return "refused";
  }
  const fetch = store.fetch ?? globalThis.fetch.bind(globalThis);
  // Says which status the provider refused the change with, or what failed.
  const report = (details) => log("provider refused or failed", details);
  const result = await sendChange(claim.value.session, change, { fetch, keep, report });
  try {
    // Even a change that is undone before the next read retires every
    // selection made before it.
    await store.swap(claim, "active", {
      ...claim.value,
      sourceId: crypto.randomUUID(),
      readUntil: 0,
    });
  } catch (error) {
    // The owner revoked the account meanwhile. The next read will fail.
    log("change not settled", { error });
  }
  return result;
}

// Replace an item only after storing its old state. `version` comes from
// Vault: a new ID and a sealed note, which Sync cannot read. Nothing is sent
// if `save` fails.
export async function replace(store, save, id, digest, sourceId, change, version) {
  return await submit(store, id, digest, sourceId, change, async (userId, item) => {
    exact(version, ["id", "note"]);
    await save({ ...version, userId, itemId: change.id, record: JSON.stringify(item) });
  });
}
