# Recludat design

The [verification record](research/README.md) covers the implementation,
measured limits and conditions for connecting a real account. The private
Workers currently have no live account or enrollment authority. The
managed adapter and owner unlock path use synthetic fixtures.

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
   intended provider endpoint. Keep both secrets out of AI tools, logs
   and persistent storage. Stop if in-browser unlock cannot be supported.
2. Stage provider tokens at Sync and protected key material at Vault
   separately. Activate only after both halves match, the account-specific
   cryptographic state opens and the one-use enrollment is current. Empty
   vaults need the same identity checks. Reject replay, substitution,
   expiration or a missing half. A restart uses protected enrollment.
3. Check the provider revision on use. A missing, ambiguous or changed revision
   requires a full sync. A missing local snapshot needs a full sync even when
   the revision matches. Invalidate the previous generation before fetching.
   Authenticate the source of the expected record digest separately from the
   submitter. A digest supplied by Sync alone proves no authority. Verify the
   entire generation, then atomically publish its immutable pointer. Failure
   denies new uses. Parallel refreshes need serialization per account. On each
   read, check the full envelope digest and structure, then pass at most one
   64-item page or the selected record to the SDK. Do not retain a decrypted
   snapshot between independent requests.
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

An untrusted relay would require authenticated end-to-end protection
with replay and destination checks before it can carry sensitive traffic.

### Revocation and exposure

A revocation ledger must survive data restoration. Exclude generations older
than a reset, logout, explicit deletion or revocation, including late writes and
replies from older runs. Check on startup, during continued use and immediately
before releasing a result. Stop new grants, discard in-flight results and
terminate affected managed sessions when necessary. A restored image or an older
Worker version cannot clear a revocation. A reset invalidates profile history.
An MCP disconnect concerns that connection. Bitwarden revocation cuts off
provider access. Expiring a site session still requires action at that site.
After an ordinary website logout
[Pateat can log in again](https://github.com/risu729/pateat/blob/210f6d02b0bb616fa022246a13908800dcd382c4/docs/adr/0062-log-in-again-after-a-logout.md?plain=1#L183-L233)
according to policy. It must respect a pause, manual lock or disabled
connection.

| Hypothetical exposure | Consequence and response |
| --- | --- |
| Public router alone | No automatic bulk vault read. Check what the affected browser could see or do. |
| Site cookie, Chrome or site TLS termination | Revoke affected site sessions and assess any values visible while filling. |
| Sync token | Revoke the provider connection. Review the upstream actions authorized by the token. |
| Authorization signing key or epoch | Invalidate affected grants and generations independently of the stored records. |
| Wrapping key | Rotate the wrapping key and evaluate whether any earlier wrapped keys escaped. Rewrapping cannot recover copies already made. |
| Account key and corresponding ciphertext | Treat the matching credentials as exposed. Replace affected passwords, TOTP seeds, recovery codes, API keys and stored passkeys. |

These are design consequences. No incident was observed in the experiments.
[Bitwarden key rotation](https://bitwarden.com/help/account-encryption-key/)
cannot recall old copies or invalidate a site cookie. Grouping items in folders
provides no independent cryptographic boundary. A nonextractable key still
allows misuse if an attacker can invoke its decrypt operation freely.

## Managed Pateat

[Pateat](https://github.com/risu729/pateat/blob/main/docs/adr/0093-recludat-managed-vault.md)
keeps its local sync and decryption. Its separate trusted managed client can
enumerate all items in pages. It finishes all pages before deciding which
account to use. The consumer keeps item and group membership, URI rules and
equivalent domains, custom-field identities and review evidence, exclusions,
linked fields, quarantine, defaults, frame context and the distinction between
missing data and no match. Handles stay in the trusted extension. Recheck the
running attempt, tab, documents, page and top-level destination before release.

Each authorized Browser MCP session can use the ordinary Pateat flow. Pateat
chooses the item. Browser MCP receives no raw vault result and adds no second
site allowlist. If sign-in is unsupported or needs a person, report the
reason. Never silently switch accounts or vaults.

Pagination bounds transfers. Compromise of the trusted extension or its
authorized relay could expose the entire connected vault. Vault relies on
Pateat for the actual tab and legitimacy of the action. The extension can
request individual results but receives no provider token or USK.

The remote path omits a second master-password prompt. A selected passkey
can answer without another user action by default. Verify the origin, relying
party, challenge, allowlist, credential, counter and policy. Disambiguation
still matters. The assertion's UP and UV flags describe Pateat's configured
behavior and cannot be used as evidence of a fresh human approval.
Return current codes and full assertions. Seeds, private keys and arbitrary
signing operations stay outside the consumer interface.

The standalone Rust client checks the correlated wire reply and bounds. The
provider client keeps SDK types private. Keep request construction, response
decoding and validation in Rust where practical. Use narrow JS adapters for
host-specific I/O. Ordinary JS calls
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
