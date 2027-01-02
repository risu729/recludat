// The owner's sign-in at the provider. Each step is one relayed request, and the last
// one connects the account. The record keeps the small state between them, with the
// provider's tokens, which never reach the browser. No password verifier or one-time
// code is stored.
import { tokenClaims } from "../../packages/provider/src/account-response.ts";
import { admitRelayRequest, relayProvider } from "../../enrollment/provider-relay.mjs";
import { prepareAccount, sessionTokens } from "../../enrollment/provider-session.mjs";
import { admitProviderSession } from "../../enrollment/provider-sync.mjs";
import { connectionId, live } from "../ticket.mjs";
import { check, concealed, fingerprint, serverEnvironment, step } from "../wire.mjs";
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
  check(prior.phase === "pending" && prior.id === id && !prior.value.busy);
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

function accepted(ticket, request, outcome) {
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
  // An older account still needs the numeric KDF settings of this answer.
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
    tokens,
  };
}

async function mapped(ticket, flow, sync) {
  const { email, userId, deviceIdentifier, tokens, legacy } = flow;
  const prepared = prepareAccount(
    { profile: profile(ticket), email, userId },
    {
      kind: "authenticated",
      tokens: { accessToken: tokens.accessToken, tokenType: "Bearer", expiresIn: 1 },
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
  const { binding, kdf } = prepared;
  // The owner's browser opens the account key with the password from this alone.
  const next = { step: "stage", deviceIdentifier, tokens, binding, kdf, digests };
  return { answer: prepared, next };
}

// What the browser gets, and the state for the next step.
async function advance(ticket, flow, request, result) {
  const { op, deviceIdentifier } = request;
  if (op === "prelogin")
    return { answer: result, next: { step: "password", email: request.email } };
  if (op === "sync") return await mapped(ticket, flow, result);
  if (op === "send-email") {
    check(result.kind === "sent");
    return { answer: result, next: { ...flow, emailSent: true } };
  }
  if (result.kind === "mfa-required") {
    const { supportedProviders: providers } = result;
    check(!flow.providers && providers.length > 0);
    return { answer: result, next: { ...flow, step: "mfa", deviceIdentifier, providers } };
  }
  if (result.kind === "new-device-verification-required") {
    check(!flow.needsDevice && !result.invalidOtp);
    const { provider } = request.twoFactor ?? {};
    const next = { ...flow, step: "new-device", deviceIdentifier, needsDevice: true };
    return { answer: result, next: provider === undefined ? next : { ...next, provider } };
  }
  check(result.kind === "authenticated");
  return { answer: { kind: result.kind }, next: accepted(ticket, request, result) };
}

export async function relay({ store, fetch }, id, index, input) {
  return guarded(async () => {
    const prior = await pending(store, id);
    const { ticket, next = 0, flow = { step: "prelogin" } } = prior.value;
    check(Number.isSafeInteger(index) && index >= 0 && index < 7 && index === next);
    const request = admitRelayRequest(input);
    validateStep(flow, request);
    if (request.op === "sync") check(flow.tokens.expiresAt > Date.now());

    // The durable reservation comes first. If the attempt dies here or delivery
    // fails, nobody can repeat this provider call.
    const claim = await store.swap(prior, "pending", { ticket, busy: true });
    live(ticket, id);
    const options = {
      server: ticket.server,
      connectionId,
      email: flow.email,
      userId: flow.userId,
      accessToken: flow.tokens?.accessToken,
      fetch,
    };
    const result = await step(request.op, () => relayProvider(request, options));
    const { answer, next: progress } = await advance(ticket, flow, request, result);
    live(ticket, id);
    await store.swap(claim, "pending", { ticket, next: index + 1, flow: progress });
    return answer;
  });
}

// The session and the key of the account, both for the same user.
function connectionOf({ tokens, deviceIdentifier, binding, kdf }, userKey, securityVersion) {
  const { userId, email, accountVersion, profile: server } = binding;
  const session = admitProviderSession({
    ...binding,
    ...tokens,
    deviceIdentifier,
    kdf,
    minimumSecurityVersion: securityVersion,
  });
  check(session.expiresAt > Date.now());
  const metadata = { userId, connectionId, accountVersion, securityVersion };
  return { session, enrollment: { metadata, email, profile: server, userKey } };
}

/**
 * Connects the account whose key the owner has opened in the browser. `digest` names
 * the content that the browser verified, with its signed security version.
 */
export async function finish({ store, fetch, openSnapshot }, id, unlocked) {
  return guarded(async () => {
    const prior = await pending(store, id);
    const { ticket, flow } = prior.value;
    check(flow?.step === "stage");
    const { userKey, securityVersion, digest } = unlocked;
    check(typeof userKey === "string" && userKey.length > 0 && userKey.length <= 4096);
    check([1, 2].includes(securityVersion));
    check(typeof digest === "string" && digest === flow.digests[securityVersion - 1]);
    const { session, enrollment } = connectionOf(flow, userKey, securityVersion);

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
