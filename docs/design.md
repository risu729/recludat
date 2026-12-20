# Recludat design

Decision on December 20, 2026. Supersedes the extension scope and product-wide
write deferral in the [earlier experiments](research/2026-12-15.md). See the
[implementation evidence and open gates](research/README.md).

A managed browser needs to sign in without receiving the owner's Bitwarden
master password. A separate Recludat MCP client should eventually help
maintain logins, including generating credentials and writing changes. The
browser MCP operates the browser. It receives no vault RPC or enrollment UI.

## Responsibilities

| Component | Authority | Constraints |
| --- | --- | --- |
| Owner enrollment page | Open the existing user symmetric key (USK) inside the owner's browser | Separate authenticated session outside AI control, recording and browser snapshots |
| Sync | Provider authentication, refresh and encrypted records | No USK, decryption or field access |
| Vault | Verify and decrypt one account generation, answer authorized requests | No public endpoint or provider bearer token |
| Pateat in a managed browser | Enumerate the entire connected catalog and use selected logins | Enforce browser, account, item, site and field choices in the trusted extension |
| Recludat MCP | Search, generate and manage logins, progressively authorized | Separate read, use, disclosure and change permissions |
| Browser MCP | Browser operations | Cannot choose a vault role, proxy arbitrary RPC or fetch the catalog |

The two private JavaScript Workers share a Cloudflare account. Only a named
[service binding](https://developers.cloudflare.com/workers/runtime-apis/bindings/service-bindings/)
can connect Sync to the intake. The managed extension will require a dedicated
authenticated transport to Pateat's entrypoint. A page, browser profile,
self-declared URL or MCP argument cannot establish that identity. There are no
routes, custom domains, workers.dev or preview URLs. The current artifacts
lack live source and authority bindings and refuse operations without them.

Rust and WebAssembly do not hide secrets from their hosts. Trust includes the
enrollment page and its publisher, the managed transport, Pateat, Vault and
the principals that can change their code or bindings. A credential able to
deploy both Workers is powerful enough to change both boundaries. A standard
provider sync token may also authorize upstream writes. Using the
[provider's API scope](https://github.com/bitwarden/server/blob/1115778cd68190375a909d700483ba70c0d7e9bd/src/Api/Startup.cs#L111-L116)
only for sync does not make it read-only.

A site can observe filled values. A browser operator may also reuse a session.
Keeping the master password out of AI tools depends on never enrolling in the
managed browser or storing that password in an ordinary login. These limits
apply even if a future MCP tool returns no secret strings.

## Enrollment and freshness

This section describes the required production behavior. The implementation
uses synthetic unlock material, an isolated upstream and a test authority.
The [owner browser test](../tests/enrollment.test.mjs) covers the local
unlock step. Its trusted test host supplies the binding and the digest of
the encrypted envelope. The receiver checks the submitted material against
an independent fixture. A new unlock function can submit the same grant
again, so the receiver must enforce single use. Authenticating the owner,
transport and receiver in production remains open.

1. Bind an authenticated owner's one-time enrollment to the provider server,
   user ID, connection, key generation, nonce and expiry. Email alone is
   insufficient. Derive and open the USK in that browser, including Argon2id
   and supported legacy accounts. Keep the password out of network requests,
   storage and logs. Send any required derived authenticator only to its
   intended provider endpoint. Stop if in-browser unlock cannot be supported.
2. Stage provider tokens at Sync and protected key material at Vault
   separately. Activate only after both halves match, the account-specific
   cryptographic state opens and the one-use enrollment is current. Empty
   vaults need the same identity checks. Reject replay, substitution,
   expiration or a missing half. A restart uses protected enrollment.
3. Check the provider revision on use. A missing, ambiguous or changed
   revision requires a full sync. Invalidate the previous generation before
   fetching. Authenticate the source of the expected record digest separately
   from the submitter. A digest supplied by Sync alone proves no authority.
   Verify the entire generation, then atomically publish its immutable pointer.
   Failure denies new uses. Parallel refreshes need serialization per account.
   On each read, check the full envelope digest and structure, then pass at
   most one 64-item page or the selected record to the SDK. Do not retain
   a decrypted snapshot between independent requests.
4. A key rotation or re-enrollment always publishes a fresh snapshot ID.
   Bind every page, field and assertion to the connection, user, key generation
   and snapshot. Recheck freshness and revocation immediately before release.
   Reject duplicates, gaps, partial results, stale handles and unknown fields.
   A pointer restored from backup cannot override a separately maintained
   revocation record. Unavailable or ambiguous revocation status stops use.
5. Establish restart and rollback behavior before selecting durable storage.
   A private immutable object plus a generation pointer is a candidate.
   Measure memory, CPU, transfer and storage limits at realistic sizes.
   Previously delivered values and site sessions cannot be recalled.

A separate broker, per-item authorization service, automation-only vault,
external decryptor, dedicated Cloudflare account and CRX distribution were
considered and excluded from the initial scope. A future untrusted relay
would need authenticated end-to-end protection with replay and destination
checks before it can carry sensitive traffic.

## Managed Pateat

[Pateat](https://github.com/risu729/pateat/issues/2142) keeps its local sync
and decryption. Its separate trusted managed client can enumerate all items in
pages. It finishes all pages before deciding which account to use. The
consumer keeps item and group membership, URI rules and equivalent domains,
custom-field identities and review evidence, exclusions, linked fields,
quarantine, defaults, frame context and the distinction between missing data
and no match. Handles stay in the trusted extension. Recheck the running
attempt, tab, documents, page and top-level destination before release.

The remote path omits a second master-password prompt. A selected passkey
can answer without another user action by default. Verify the origin, relying
party, challenge, allowlist, credential, counter and policy. Disambiguation
still matters. The assertion's UP and UV flags describe Pateat's configured
behavior and cannot be used as evidence of a fresh human approval.
Return current codes and full assertions. Seeds, private keys and arbitrary
signing operations stay outside the consumer interface.

The standalone Rust client checks the correlated wire reply and bounds. The
provider client uses the upstream Rust SDK. Ordinary JS owns I/O and calls
the WASM modules. The two implementations share Pateat's admission and
selection logic through [pinned sources](../scripts/reference.mjs).

## Recludat MCP and changes

Read/write support is a product goal. No management tools are enabled here.
A proposed first contract lists only item ID, label, site, revision and an
optional masked username. Exclude arbitrary notes, query strings, history
and attachments. Never search secret values as a yes/no oracle. General
disclosure of saved passwords remains undecided.

1. Bind a generation operation to the authenticated caller, connection,
   destination, account, purpose and expiry. On update, include item ID and
   expected revision. Generate once in Vault and protect the pending value.
   An operation ID alone grants no disclosure. Retry with the same operation.
2. Deliver through Pateat to the specific new-password and confirmation
   fields. A successful fill establishes neither website acceptance nor vault
   persistence. Confirm the site result before writing the same pending value.
3. Begin with typed creation and partial updates to personal logins. Require
   independent authorization bound to the intended fields and sealed changes,
   revision, account, generation, operation and expiry. Treat destination
   and matching-rule changes separately. Forbid forwarding, secret-to-label
   copying and generic replacement payloads. Deletion, sharing, export and
   organization changes need separate decisions.
4. Keep the command handler away from the USK, wrapping secrets, grant keys,
   provider tokens and bulk storage. Verify the latest full internal view,
   permissions and revision. Apply the approved delta in Vault and preserve
   item keys, attachments, passkeys, history and unknown fields or abort.
   Never reconstruct an update from a display projection. The sender submits
   only the bound ciphertext to the fixed provider operation.
5. Re-sync to reconcile the result. A revision hint alone cannot guarantee an
   atomic conditional update. Track pending, confirmed, conflicting and
   unknown outcomes. Never blindly replay a creation or ambiguous update.
   If only the site changed, retain a protected owner-recoverable copy after
   fill authorization expires. Revocation ends AI use. Dispose of the copy
   on confirmation or owner resolution.

The approval UI, recovery retention, account authentication, protected key
storage, revocation authority and managed transport remain open decisions.
