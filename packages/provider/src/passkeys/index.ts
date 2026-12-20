// SPDX-License-Identifier: GPL-3.0-only
// Protocol helpers shared with Pateat. UI, site preferences and account choice
// stay with the consumer. The source revision for the adapted modules is
// https://github.com/risu729/pateat/tree/c1097523dc5d04b36970f1e31b221ae510659972.

export {
  AUTHENTICATOR_FLAGS,
  buildAssertionAuthenticatorData,
  createPasskeyAssertion,
  matchingPasskeys,
  serializeGetClientData,
  type AssertionFlags,
  type AssertionSigner,
  type PasskeyAssertion,
  type PasskeyCandidate,
  type PasskeyRequestScope,
} from "./assertion.js";
export { concatBytes, equalBytes, fromBase64Url, sha256, toBase64Url } from "./encoding.js";
export {
  INITIAL_PASSKEY_POLICY,
  MAX_ALLOW_CREDENTIALS,
  admitGetRequest,
  bridgedGetRequestSchema,
  credentialDescriptorSchema,
  describeInvalidRequest,
  type Admission,
  type AdmittedGetRequest,
  type BridgedGetRequest,
  type DelegationReason,
  type InvalidRequestReport,
  type PasskeyPolicy,
} from "./request.js";
export { resolveRpId, type RpIdResult } from "./rp-id.js";
