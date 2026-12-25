// Shared admission for the isolated owner Worker and Sync. No SDK or network.
import * as v from "valibot";
import {
  createBitwardenAccountMapper,
  admitPreparedBitwardenAccount,
} from "../packages/provider/src/account.ts";
import { same, tokenClaims, uuid } from "../packages/provider/src/account-response.ts";
import { bitwardenEmail } from "../packages/provider/src/email.ts";
import {
  bitwardenEndpoints,
  normalizeBitwardenProfile,
} from "../packages/provider/src/environment.ts";
import { kdfSchema } from "../packages/provider/src/local-crypto-admission.ts";
import { check, identifier, serverEnvironment } from "../workers/wire.mjs";
import { orderPrepared } from "./provider-order.mjs";

const token = v.pipe(v.string(), v.maxLength(16384), v.regex(/^[A-Za-z0-9._~+/-]+=*$/u));
const sessionSchema = v.strictObject({
  profile: v.unknown(),
  email: bitwardenEmail,
  userId: uuid,
  accountVersion: v.picklist(["v1", "v2"]),
  minimumSecurityVersion: v.picklist([1, 2]),
  accessToken: token,
  refreshToken: token,
  expiresAt: v.pipe(v.number(), v.integer(), v.minValue(1), v.maxValue(Number.MAX_SAFE_INTEGER)),
  deviceIdentifier: uuid,
  // A legacy V1 sync omits KDF parameters. Keep only these public settings,
  // never the token response's encrypted keys, challenges or other fields.
  kdf: kdfSchema,
});

// The normalizer also accepts loopback HTTP and a trailing slash for Pateat.
// Here a Vaultwarden server has only the exact form that the ticket holds.
export function providerProfile(input) {
  const result = normalizeBitwardenProfile(input);
  check(result.ok);
  if (result.data.environment.kind === "self-hosted")
    check(serverEnvironment(input.environment.baseUrl).kind === "self-hosted");
  identifier(result.data.connectionId);
  return result.data;
}

export function checkIssuer(claims, profile) {
  if (profile.environment.kind === "self-hosted") {
    // Vaultwarden 1.38.0 src/auth.rs LoginJwtClaims has scope, no aud.
    check(claims.iss === profile.environment.baseUrl + "|login");
    check(claims.aud === undefined && same(claims.scope, ["api", "offline_access"]));
  } else {
    check(claims.iss === bitwardenEndpoints(profile).identityUrl);
    // Bitwarden's tokens name the API in scope. They have no aud, because its
    // server registers the API resource without scopes.
    // https://github.com/bitwarden/server/blob/416c90ae0a4025ac4ce9b209c9d78beabebfe60c/src/Identity/IdentityServer/ApiResources.cs#L14
    check(Array.isArray(claims.scope) && claims.scope.includes("api"));
    check(claims.aud === undefined || [claims.aud].flat().includes("api"));
  }
}

// The trusted provider's HTTPS response and stored session establish the
// source. Unverified claims only constrain reuse and detect mix-ups.
function expiry(accessToken, { profile, email, userId, deviceIdentifier, clientId }) {
  const claims = tokenClaims(accessToken, 0);
  checkIssuer(claims, profile);
  check(["web", "browser"].includes(claims.client_id));
  // Vaultwarden always names the device.
  if (profile.environment.kind === "self-hosted" || claims.device !== undefined)
    check(claims.device === deviceIdentifier);
  if (clientId) check(claims.client_id === clientId);
  check(v.is(uuid, claims.sub) && (!userId || claims.sub.toLowerCase() === userId));
  check(v.is(bitwardenEmail, claims.email) && claims.email.toLowerCase() === email);
  check(Number.isSafeInteger(claims.exp * 1000));
  return claims.exp * 1000;
}

export function sessionTokens(tokens, binding, receivedAt) {
  const { accessToken, refreshToken, expiresIn } = tokens;
  check(tokens.tokenType === "Bearer" && Number.isSafeInteger(expiresIn) && expiresIn > 0);
  const expiresAt = Math.min(expiry(accessToken, binding), receivedAt + expiresIn * 1000);
  check(expiresAt > Date.now());
  return {
    accessToken,
    refreshToken: refreshToken ?? binding.refreshToken,
    expiresAt,
  };
}

// Expired access tokens can still identify the session due for renewal.
// No caller can supply hostnames or a second, unrelated account binding.
export function admitProviderSession(input) {
  try {
    const checked = v.safeParse(sessionSchema, structuredClone(input));
    check(checked.success);
    const session = checked.output;
    session.profile = providerProfile(session.profile);
    check(session.email === session.email.toLowerCase());
    check(session.expiresAt <= expiry(session.accessToken, session));
    return session;
  } catch {
    throw new Error("unavailable");
  }
}

export function prepareAccount(binding, authenticated, sync) {
  const { profile, email, userId, accountVersion, minimumSecurityVersion } = binding;
  const mapper = createBitwardenAccountMapper(
    profile,
    accountVersion
      ? { kind: "known", profile, email, userId, accountVersion, minimumSecurityVersion }
      : { kind: "bootstrap", email },
    { newerTypes: true },
  );
  check(mapper.ok);
  const mapped = mapper.data.map({ connectionId: profile.connectionId, authenticated, sync });
  check(mapped.ok);
  const admitted = admitPreparedBitwardenAccount(mapped.data, profile);
  check(admitted.ok);
  const prepared = admitted.data;
  // Retain the mapper's bounded omission markers in the signed-off snapshot.
  // A missing key, a malformed item or unsupported encryption still fails.
  check(
    prepared.uriMatchContext &&
      prepared.ciphers.length + prepared.unavailableItems.length <= 10_000 &&
      prepared.unavailableItems.every(({ reason }) => reason === "unsupported-cipher-type"),
  );
  if (userId) check(prepared.binding.userId === userId);
  // Changing the account's key format or KDF requires owner re-enrollment.
  if (accountVersion) {
    check(prepared.binding.accountVersion === accountVersion && same(prepared.kdf, binding.kdf));
  }
  return orderPrepared(prepared);
}
