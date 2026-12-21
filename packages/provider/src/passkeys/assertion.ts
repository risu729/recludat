// SPDX-License-Identifier: GPL-3.0-only
/*! Copyright (c) 2026 Pateat contributors.
 * Adapted for Recludat on 2026-12-20 from Pateat c109752:
 * apps/extension/src/passkeys/assertion.ts, authenticator-data.ts,
 * client-data.ts and the credential eligibility check in select.ts
 */

import { concatBytes, sha256, toBase64Url } from "./encoding.js";
import type { AdmittedGetRequest } from "./request.js";

/** Secret-free candidate metadata from a vault item. */
export interface PasskeyCandidate {
  readonly credentialId: string;
  readonly rpId: string;
  readonly userHandle: string | null;
  readonly discoverable: boolean;
  readonly counter: number;
}

export interface PasskeyRequestScope {
  readonly rpId: string;
  readonly allowCredentialIds: readonly string[];
}

/** Filter by RP and the listed IDs. Without a list, require a discoverable credential. */
export function matchingPasskeys<TCandidate extends PasskeyCandidate>(
  request: PasskeyRequestScope,
  candidates: readonly TCandidate[],
): TCandidate[] {
  const allowed = new Set(request.allowCredentialIds);
  return candidates.filter(
    (candidate) =>
      candidate.rpId === request.rpId &&
      (allowed.size > 0
        ? allowed.has(candidate.credentialId)
        : candidate.discoverable && candidate.userHandle !== null),
  );
}

export const AUTHENTICATOR_FLAGS = Object.freeze({
  userPresent: 0x01,
  userVerified: 0x04,
  backupEligible: 0x08,
  backupState: 0x10,
});

export interface AssertionFlags {
  readonly userPresent: boolean;
  readonly userVerified: boolean;
  readonly backupEligible: boolean;
  readonly backupState: boolean;
}

/** Encode the RP ID hash, flags and counter without attested data or extensions. */
export async function buildAssertionAuthenticatorData(
  rpId: string,
  flags: AssertionFlags,
  counter: number,
): Promise<Uint8Array<ArrayBuffer>> {
  if (!Number.isInteger(counter) || counter < 0 || counter > 0xff_ff_ff_ff)
    throw new RangeError("Invalid signature counter");
  if (flags.backupState && !flags.backupEligible) throw new RangeError("BS requires BE");
  let value = 0;
  if (flags.userPresent) value |= AUTHENTICATOR_FLAGS.userPresent;
  if (flags.userVerified) value |= AUTHENTICATOR_FLAGS.userVerified;
  if (flags.backupEligible) value |= AUTHENTICATOR_FLAGS.backupEligible;
  if (flags.backupState) value |= AUTHENTICATOR_FLAGS.backupState;
  const tail = new Uint8Array(5);
  tail[0] = value;
  new DataView(tail.buffer).setUint32(1, counter);
  // RP IDs are canonical ASCII domains, so their UTF-8 and byte-string forms agree.
  return concatBytes(await sha256(new TextEncoder().encode(rpId)), tail);
}

const encoder = new TextEncoder();

/** Follow the exact escaping of WebAuthn's CCDToString. */
function ccdToString(value: string): string {
  let encoded = '"';
  for (const char of value) {
    const code = char.codePointAt(0)!;
    if (code === 0x22) encoded += '\\"';
    else if (code === 0x5c) encoded += "\\\\";
    else if (code < 0x20) encoded += `\\u${code.toString(16).padStart(4, "0")}`;
    else encoded += char;
  }
  return `${encoded}"`;
}

/**
 * Serialize same-origin `webauthn.get` client data in the specification's fixed member order.
 * Cross-origin callers are not admitted, so `crossOrigin` is false and `topOrigin` is absent.
 */
export function serializeGetClientData(challenge: Uint8Array, origin: string): Uint8Array {
  return encoder.encode(
    `{"type":${ccdToString("webauthn.get")},"challenge":${ccdToString(toBase64Url(challenge))},` +
      `"origin":${ccdToString(origin)},"crossOrigin":false}`,
  );
}

/** JSON-safe assertion fields for the page, with binary values encoded as unpadded base64url. */
export interface PasskeyAssertion {
  readonly credentialId: string;
  readonly clientDataJSON: string;
  readonly authenticatorData: string;
  readonly signature: string;
  readonly userHandle: string | null;
}

/** Sign authenticatorData || clientDataHash where the private key lives and return DER. */
export type AssertionSigner = (
  authenticatorData: Uint8Array<ArrayBuffer>,
  clientDataHash: Uint8Array<ArrayBuffer>,
) => Promise<Uint8Array>;

/**
 * Build a zero-counter assertion. UP is always set and UV follows the admitted policy.
 * BE and BS match synced vault credentials.
 */
export async function createPasskeyAssertion(
  request: AdmittedGetRequest,
  credential: PasskeyCandidate,
  sign: AssertionSigner,
): Promise<PasskeyAssertion> {
  // Check the selected credential again at the point of use.
  if (credential.counter !== 0 || matchingPasskeys(request, [credential]).length !== 1)
    throw new RangeError("Ineligible credential");
  const clientDataJSON = serializeGetClientData(request.challenge, request.origin);
  const authenticatorData = await buildAssertionAuthenticatorData(
    request.rpId,
    {
      userPresent: true,
      userVerified: request.userVerified,
      backupEligible: true,
      backupState: true,
    },
    0,
  );
  const signature = await sign(authenticatorData, await sha256(clientDataJSON));
  return Object.freeze({
    credentialId: credential.credentialId,
    clientDataJSON: toBase64Url(clientDataJSON),
    authenticatorData: toBase64Url(authenticatorData),
    signature: toBase64Url(signature),
    userHandle: credential.userHandle,
  });
}
