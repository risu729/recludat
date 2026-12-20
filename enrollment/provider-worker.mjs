// Only the isolated owner page owns this disposable Worker.
// A master password stays local. The grant verifier and bearer tokens
// are also visible to the private relay when explicitly using hosted mode.
import * as sdk from "@bitwarden/sdk-internal/index.js";
import * as v from "valibot";
import { uuid } from "pateat/packages/bitwarden/src/account-response";
import { derivePasswordAuthentication } from "pateat/packages/bitwarden/src/auth-crypto";
import { bitwardenEmail } from "pateat/packages/bitwarden/src/email";
import { createLocalCryptoSession } from "pateat/packages/bitwarden/src/local-crypto";
import { createBitwardenTransport } from "pateat/packages/bitwarden/src/transport";
import { check, exact } from "../workers/wire.mjs";
import {
  checkSize,
  enrollmentFetch,
  PROVIDER_REQUEST_LIMIT,
  PROVIDER_RESPONSE_LIMIT,
} from "./provider-protocol.mjs";
import {
  admitProviderSession,
  providerProfile,
  prepareAccount,
  sessionTokens,
} from "./provider-session.mjs";

check(
  typeof DedicatedWorkerGlobalScope === "function" &&
    globalThis instanceof DedicatedWorkerGlobalScope &&
    globalThis.isSecureContext &&
    ["https:", "chrome-extension:"].includes(location.protocol),
);
// No SDK diagnostics or SDK network access. Only the connection-scoped
// transport below receives the native fetch function.
for (const method of ["log", "info", "warn", "error", "debug", "trace"]) {
  console[method] = () => {};
}
const providerFetch = globalThis.fetch.bind(globalThis);
globalThis.fetch = () => Promise.reject(new Error("unavailable"));

function message(event) {
  check(
    event.origin === "" &&
      event.source === null &&
      event.isTrusted &&
      event.currentTarget === globalThis &&
      event.ports.length === 0,
  );
  return event.data;
}

function ownerRequest(prompt) {
  return new Promise((resolve, reject) => {
    globalThis.onmessage = (event) => {
      globalThis.onmessage = null;
      try {
        resolve(message(event));
      } catch {
        reject(new Error("unavailable"));
      }
    };
    globalThis.postMessage(prompt);
  });
}

// Hosted mode exposes only four operation-specific payloads. Never relay
// raw fetch arguments, endpoint URLs, caller headers, a password or key.
function hostedTransport() {
  async function exchange(request) {
    checkSize(request, PROVIDER_REQUEST_LIMIT);
    const data = await ownerRequest({ kind: "relay", request });
    checkSize(data, request.op === "sync" ? PROVIDER_RESPONSE_LIMIT : 256 * 1024);
    return { ok: true, data };
  }
  return {
    prelogin: ({ email }) => exchange({ op: "prelogin", email }),
    passwordToken: ({ email, masterPasswordHash, device, twoFactor, newDeviceOtp }) =>
      exchange({
        op: "password",
        email,
        masterPasswordHash,
        deviceIdentifier: device.identifier,
        ...(twoFactor
          ? { twoFactor: { provider: twoFactor.provider, code: twoFactor.token } }
          : {}),
        ...(newDeviceOtp ? { newDeviceOtp } : {}),
      }),
    sendEmailLoginCode: ({ email, masterPasswordHash, deviceIdentifier }) =>
      exchange({ op: "send-email", email, masterPasswordHash, deviceIdentifier }),
    sync: ({ accessToken }) => exchange({ op: "sync", accessToken }),
  };
}

function code(value) {
  check(typeof value === "string" && /^\d{6}$/u.test(value));
  return value;
}

async function secondFactor(transport, request, providers) {
  check(
    Array.isArray(providers) &&
      providers.length > 0 &&
      providers.length <= 2 &&
      providers.every((value) => value === 0 || value === 1),
  );
  const prompt = { kind: "mfa-required", providers };
  const challengeCode = v.strictObject({
    provider: v.picklist(providers),
    code: v.pipe(v.string(), v.regex(/^\d{6}$/u)),
  });
  const factor = (answer) => ({
    provider: answer.provider,
    token: answer.code,
    remember: false,
  });
  // The server challenge defines the available factors. A delivery
  // request cannot count as verification or choose another recipient.
  const first = await ownerRequest(prompt);
  const entered = v.safeParse(challengeCode, first);
  if (entered.success) return factor(entered.output);
  check(providers.includes(1));
  check(v.is(v.strictObject({ sendEmail: v.literal(true) }), first));
  const sent = await transport.sendEmailLoginCode({
    connectionId: request.connectionId,
    email: request.email,
    masterPasswordHash: request.masterPasswordHash,
    deviceIdentifier: request.device.identifier,
  });
  check(sent.ok && sent.data.kind === "sent");
  const answer = v.safeParse(challengeCode, await ownerRequest(prompt));
  check(answer.success);
  return factor(answer.output);
}

async function authorize(
  transport,
  { profile: { connectionId }, email, deviceIdentifier },
  password,
) {
  const mode = "password";
  // The password route supports both flat legacy and modern KDF settings.
  const prelogin = await transport.prelogin({ connectionId, email, mode });
  check(prelogin.ok);
  const derived = await derivePasswordAuthentication(
    { connectionId, email, password, prelogin: { mode, response: prelogin.data } },
    sdk,
  );
  check(derived.ok);
  const request = {
    ...derived.data,
    email,
    device: { identifier: deviceIdentifier, name: "Recludat Chrome" },
  };

  // At most one explicit answer per ceremony. No silent retries, fallback
  // to another method, remembered MFA token, SSO, or recovery-code use.
  for (;;) {
    const response = await transport.passwordToken(request);
    check(response.ok);
    const outcome = response.data;
    if (outcome.kind === "authenticated") return outcome;
    if (outcome.kind === "mfa-required") {
      check(!request.twoFactor);
      request.twoFactor = await secondFactor(transport, request, outcome.supportedProviders);
    } else if (outcome.kind === "new-device-verification-required") {
      check(!request.newDeviceOtp && !outcome.invalidOtp);
      const answer = await ownerRequest({ kind: outcome.kind });
      exact(answer, ["newDeviceOtp"]);
      request.newDeviceOtp = code(answer.newDeviceOtp);
    } else throw new Error("unavailable");
  }
}

async function unlock(prepared, password) {
  const { profile, userId, email, accountVersion } = prepared.binding;
  const initialized = await createLocalCryptoSession(
    {
      connectionId: profile.connectionId,
      userId,
      email,
      accountCryptographicState: prepared.accountCryptographicState,
      kdf: prepared.kdf,
      organizationKeys: prepared.organizationKeys,
      minimumSecurityVersion: prepared.minimumSecurityVersion,
      unlock: { kind: "password", password, masterPasswordUnlock: prepared.masterPasswordUnlock },
    },
    sdk,
  );
  check(initialized.ok);
  try {
    // Vault verifies all ciphers before publication.
    const material = initialized.data.exportUnlockMaterial();
    check(material.ok && material.data.metadata.accountVersion === accountVersion);
    return { ...material.data, profile, email };
  } finally {
    initialized.data.dispose();
  }
}

async function enroll({ input, vaultwardenOrigin, hosted }) {
  const { module, connectionId, server, password, userId } = input;
  const keys = ["module", "connectionId", "server", "email", "password"];
  if (Object.hasOwn(input, "userId")) keys.push("userId");
  exact(input, keys);
  check(
    module instanceof WebAssembly.Module &&
      ["cloud-us", "cloud-eu", "vaultwarden"].includes(server),
  );
  check(typeof password === "string" && password.length > 0 && password.isWellFormed());
  check(userId === undefined || v.is(uuid, userId));
  check(v.is(bitwardenEmail, input.email));
  const web = location.protocol === "https:";
  if (hosted) check(web && !vaultwardenOrigin && server !== "vaultwarden");
  else if (web) check(location.origin === vaultwardenOrigin && server === "vaultwarden");
  const profile = providerProfile(
    {
      connectionId,
      environment:
        server === "vaultwarden"
          ? { kind: "self-hosted", baseUrl: vaultwardenOrigin }
          : { kind: "cloud", region: server === "cloud-eu" ? "eu" : "us" },
    },
    vaultwardenOrigin,
  );
  const binding = {
    profile,
    email: input.email.toLowerCase(),
    userId: userId?.toLowerCase(),
    deviceIdentifier: crypto.randomUUID(),
    clientId: web ? "web" : "browser",
  };

  const instance = await WebAssembly.instantiate(module, {
    "./bitwarden_wasm_internal_bg.js": sdk,
  });
  sdk.init(instance.exports);
  sdk.init_sdk(sdk.LogLevel.Error, sdk.LogLevel.Error, 0);
  const transport = hosted
    ? { ok: true, data: hostedTransport() }
    : createBitwardenTransport(profile, {
        fetch: enrollmentFetch(profile, binding.clientId, providerFetch),
      });
  check(transport.ok);
  const authenticated = await authorize(transport.data, binding, password);
  const tokens = sessionTokens(authenticated.tokens, binding, Date.now());
  check(tokens.refreshToken);
  const synced = await transport.data.sync({ connectionId, accessToken: tokens.accessToken });
  check(synced.ok);
  const prepared = prepareAccount(binding, authenticated, synced.data);
  const enrollment = await unlock(prepared, password);
  prepared.minimumSecurityVersion = enrollment.metadata.securityVersion;
  const session = admitProviderSession(
    {
      ...prepared.binding,
      ...tokens,
      minimumSecurityVersion: prepared.minimumSecurityVersion,
      kdf: prepared.kdf,
      deviceIdentifier: binding.deviceIdentifier,
    },
    { vaultwardenOrigin },
  );
  check(session.expiresAt > Date.now());
  return { enrollment, session, prepared };
}

globalThis.onmessage = async (event) => {
  globalThis.onmessage = null;
  try {
    globalThis.postMessage(await enroll(message(event)));
  } catch {
    globalThis.postMessage(null);
  }
};
