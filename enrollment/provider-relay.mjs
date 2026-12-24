// A private, owner-authorized enrollment endpoint only. The host binds a
// short-lived grant, region and connection before dispatch and must read
// at most PROVIDER_REQUEST_LIMIT bytes before parsing the request. The
// password grant verifier and bearer tokens are secrets, never telemetry.
import * as v from "valibot";
import { tokenClaims, uuid } from "../packages/provider/src/account-response.ts";
import { bitwardenEmail } from "../packages/provider/src/email.ts";
import { createBitwardenTransport } from "../packages/provider/src/transport.ts";
import { check, identifier, serverEnvironment } from "../workers/wire.mjs";
import {
  PROVIDER_REQUEST_LIMIT,
  PROVIDER_RESPONSE_LIMIT,
  checkSize,
  enrollmentFetch,
} from "./provider-protocol.mjs";
import { checkIssuer, providerProfile } from "./provider-session.mjs";

export { PROVIDER_REQUEST_LIMIT, PROVIDER_RESPONSE_LIMIT };

const email = v.pipe(
  bitwardenEmail,
  v.check((value) => value === value.toLowerCase()),
);
const code = v.pipe(v.string(), v.regex(/^\d{6}$/u));
const challenge = {
  email,
  deviceIdentifier: uuid,
  masterPasswordHash: v.pipe(
    v.string(),
    v.regex(/^[A-Za-z0-9+/]{43}=$/u),
    v.check((value) => Uint8Array.fromBase64(value, { lastChunkHandling: "strict" }).length === 32),
  ),
};
const schema = v.variant("op", [
  v.strictObject({ op: v.literal("prelogin"), email }),
  v.strictObject({ op: v.literal("send-email"), ...challenge }),
  v.strictObject({
    op: v.literal("password"),
    ...challenge,
    twoFactor: v.optional(v.strictObject({ provider: v.picklist([0, 1]), code })),
    newDeviceOtp: v.optional(code),
  }),
  v.strictObject({
    op: v.literal("sync"),
    accessToken: v.pipe(
      v.string(),
      v.maxLength(16384),
      v.regex(/^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+){2}$/u),
    ),
  }),
]);

export function admitRelayRequest(input) {
  try {
    const request = structuredClone(input);
    checkSize(request, PROVIDER_REQUEST_LIMIT);
    const checked = v.safeParse(schema, request);
    check(checked.success);
    return checked.output;
  } catch {
    throw new Error("unavailable");
  }
}

function checkToken(accessToken, profile, email, userId, deviceIdentifier) {
  // Correlation with the pinned grant only. A decoded JWT confers no
  // authority to call this relay. The provider verifies it on GET /sync.
  const claims = tokenClaims(accessToken, Math.floor(Date.now() / 1000));
  checkIssuer(claims, profile);
  check(claims.client_id === "web");
  check(v.is(bitwardenEmail, claims.email) && v.is(uuid, claims.sub));
  if (email !== undefined) check(claims.email.toLowerCase() === email);
  if (userId !== undefined) check(claims.sub.toLowerCase() === userId);
  if (deviceIdentifier !== undefined && claims.device !== undefined)
    check(claims.device === deviceIdentifier);
}

export async function relayProvider(input, options) {
  try {
    const {
      server,
      connectionId,
      signal,
      fetch = globalThis.fetch.bind(globalThis),
      email,
      userId,
      vaultwardenOrigin,
    } = options;
    identifier(connectionId);
    const request = admitRelayRequest(input);
    const profile = providerProfile(
      { connectionId, environment: serverEnvironment(server) },
      vaultwardenOrigin,
    );
    const limit = request.op === "sync" ? PROVIDER_RESPONSE_LIMIT : 256 * 1024;
    const transport = createBitwardenTransport(profile, {
      fetch: enrollmentFetch(profile, "web", fetch, true),
      maxResponseBytes: limit,
    });
    check(transport.ok);
    const { op, ...fields } = request;
    if (op !== "sync" && email !== undefined) check(request.email === email);
    let result;
    if (op === "prelogin") {
      result = await transport.data.prelogin(
        { connectionId, email: request.email, mode: "password" },
        signal,
      );
    } else if (op === "send-email") {
      result = await transport.data.sendEmailLoginCode({ connectionId, ...fields }, signal);
    } else if (op === "password") {
      const { deviceIdentifier, twoFactor, ...rest } = fields;
      result = await transport.data.passwordToken(
        {
          connectionId,
          ...rest,
          device: { identifier: deviceIdentifier, name: "Recludat Chrome" },
          ...(twoFactor
            ? {
                twoFactor: { provider: twoFactor.provider, token: twoFactor.code, remember: false },
              }
            : {}),
        },
        signal,
      );
      if (result.ok && result.data.kind === "authenticated") {
        checkToken(
          result.data.tokens.accessToken,
          profile,
          request.email,
          userId,
          deviceIdentifier,
        );
      }
    } else {
      checkToken(request.accessToken, profile, email, userId);
      result = await transport.data.sync(
        { connectionId, accessToken: request.accessToken },
        signal,
      );
    }
    check(result.ok && !signal?.aborted);
    checkSize(result.data, limit);
    return result.data;
  } catch {
    throw new Error("unavailable");
  }
}
