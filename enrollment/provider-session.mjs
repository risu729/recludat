// Shared admission for the isolated owner Worker and Sync. No SDK or network.
import * as v from "valibot";
import {
  createBitwardenAccountMapper,
  admitPreparedBitwardenAccount,
} from "pateat/packages/bitwarden/src/account";
import { same, tokenClaims, uuid } from "pateat/packages/bitwarden/src/account-response";
import { bitwardenEmail } from "pateat/packages/bitwarden/src/email";
import {
  bitwardenEndpoints,
  normalizeBitwardenProfile,
} from "pateat/packages/bitwarden/src/environment";
import { kdfSchema } from "pateat/packages/bitwarden/src/local-crypto-admission";
import { check, identifier } from "../workers/wire.mjs";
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

// The deployment supplies one canonical HTTPS origin for Vaultwarden.
// Neither enrollment input nor a persisted session can change that pin.
export function providerProfile(input, vaultwardenOrigin) {
  const result = normalizeBitwardenProfile(input);
  check(result.ok);
  const { environment } = result.data;
  if (environment.kind === "self-hosted") {
    check(
      environment.baseUrl.startsWith("https://") &&
        environment.baseUrl === vaultwardenOrigin &&
        input.environment.baseUrl === vaultwardenOrigin,
    );
  } else check(vaultwardenOrigin === undefined);
  identifier(result.data.connectionId);
  return result.data;
}

// The trusted provider's HTTPS response and stored session establish the
// source. Unverified claims only constrain reuse and detect mix-ups.
function expiry(accessToken, { profile, email, userId, deviceIdentifier, clientId }) {
  const claims = tokenClaims(accessToken, 0);
  if (profile.environment.kind === "self-hosted") {
    // Vaultwarden 1.37.5 src/auth.rs LoginJwtClaims has scope, no aud.
    check(claims.iss === profile.environment.baseUrl + "|login");
    check(claims.aud === undefined && same(claims.scope, ["api", "offline_access"]));
    check(["browser", "web"].includes(claims.client_id) && claims.device === deviceIdentifier);
  } else {
    check(claims.iss === bitwardenEndpoints(profile).identityUrl);
    check(["web", "browser"].includes(claims.client_id) && [claims.aud].flat().includes("api"));
    check(claims.device === undefined || claims.device === deviceIdentifier);
  }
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
export function admitProviderSession(input, options = {}) {
  try {
    const checked = v.safeParse(sessionSchema, structuredClone(input));
    check(checked.success);
    const session = checked.output;
    session.profile = providerProfile(session.profile, options.vaultwardenOrigin);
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
