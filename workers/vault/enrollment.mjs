// The owner's sign-in at the provider. Each step is one relayed request, and the last
// one connects the account. AccountStore protects the small state between them. No
// grant verifier or one-time code is persisted.
import { same, tokenClaims } from "../../packages/provider/src/account-response.ts";
import { admitRelayRequest, relayProvider } from "../../enrollment/provider-relay.mjs";
import { prepareAccount, sessionTokens } from "../../enrollment/provider-session.mjs";
import { admitProviderSession } from "../../enrollment/provider-sync.mjs";
import { unseal } from "../protection.mjs";
import { sealResponse } from "../response-packet.mjs";
import { binding, connectionId, live } from "../ticket.mjs";
import { check, concealed, exact, fingerprint, serverEnvironment, step } from "../wire.mjs";
import { firstState } from "./account.mjs";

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
export async function accountLabelOf(store) {
  const { phase, value } = await store.load();
  check(phase === "active");
  const { email, profile } = value.enrollment;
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
  // Nothing here needs the grant's tokens until the owner sends the unlocked
  // account. An older account still needs its numeric KDF settings.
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
  // Only an unlocked account verifies V2's signed security version. Commit the
  // possible digests here. The last step then verifies the one that the owner sends.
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

export async function relay({ store, fetch }, id, index, payload) {
  return guarded(async () => {
    const prior = await pending(store, id);
    const { ticket, privateKey, next = 0, flow = { step: "prelogin" } } = prior.value;
    check(Number.isSafeInteger(index) && index >= 0 && index < 7 && index === next);
    const packet = await unseal(privateKey, "vault", binding(ticket, "relay-" + index), payload);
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
      fetch,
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

function admitUnlocked(enrollment, ticket) {
  exact(enrollment, ["metadata", "email", "profile", "userKey"]);
  const { metadata, userKey } = enrollment;
  exact(metadata, ["userId", "connectionId", "accountVersion", "securityVersion"]);
  check(same(enrollment.profile, profile(ticket)) && metadata.connectionId === connectionId);
  check(typeof enrollment.email === "string" && enrollment.email.length <= 320);
  check(typeof userKey === "string" && userKey.length > 0 && userKey.length <= 4096);
  check(
    ["v1", "v2"].includes(metadata.accountVersion) && [1, 2].includes(metadata.securityVersion),
  );
}

/** Connects the account that the owner has unlocked in the browser. */
export async function finish({ store, fetch, openSnapshot }, id, payload) {
  return guarded(async () => {
    const prior = await pending(store, id);
    const { ticket, privateKey, flow } = prior.value;
    check(flow?.step === "stage");
    const packet = await unseal(privateKey, "vault", binding(ticket, "stage"), payload);
    exact(packet, ["session", "enrollment", "digest"]);
    const { digest, enrollment } = packet;
    validDigest(digest);
    admitUnlocked(enrollment, ticket);
    const session = webSession(packet.session);
    check(same(session.profile, profile(ticket)) && session.email === flow.email);
    check(session.userId === flow.userId && session.deviceIdentifier === flow.deviceIdentifier);
    check(session.accountVersion === flow.accountVersion && same(session.kdf, flow.kdf));
    check(digest === flow.digests[session.minimumSecurityVersion - 1]);
    check((await fingerprint(session.accessToken)) === flow.access);
    check((await fingerprint(session.refreshToken)) === flow.refresh);
    session.expiresAt = Math.min(session.expiresAt, flow.expiresAt);
    check(session.expiresAt > Date.now());

    // From here on nobody can send this step again. Only the call that got this far
    // may clean up, so a replay cannot end a connection that succeeded.
    const claim = await store.swap(prior, "pending", { ticket, busy: true });
    try {
      const value = await firstState({ fetch, openSnapshot }, { session, enrollment, digest });
      live(ticket, id);
      await store.swap(claim, "active", value);
    } catch (error) {
      store.revoke(id);
      throw error;
    }
    return true;
  });
}
