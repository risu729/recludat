# Recludat design

A managed browser needs to sign in without receiving the owner's Bitwarden
master password. The management Worker offers three read-only tools and a
separate [owner registration page](management.md). Register only in a trusted
browser outside AI control. A browser MCP operates the managed browser.
It receives no vault RPC or enrollment UI. See the
[verification record](research/README.md) for tests and remaining limits.

## Responsibilities

| Component | Authority | Constraints |
| --- | --- | --- |
| Owner enrollment page | Open the existing user symmetric key (USK) inside the owner's browser | Separate authenticated session outside AI control, recording and browser snapshots |
| Sync | Provider authentication, refresh and encrypted records | No USK, decryption or field access |
| Vault | Verify and decrypt one account generation, answer authorized requests | No public endpoint or provider bearer token |
| Pateat in a managed browser | Enumerate the entire connected catalog and use selected logins | Enforce browser, account, item, site and field choices in the trusted extension |
| Recludat MCP | Search, get visible item data and enumerate folders | Owner Access application, explicit disclosure rules and a separate future write path |
| Browser MCP | Browser operations | Cannot choose a vault role, proxy arbitrary RPC or fetch the catalog |

Sync and Vault run as private Workers. The management Worker exposes only
the authenticated `/mcp` and `/enroll` surfaces. Never publish a development
or preview subdomain. Named
[service bindings](https://developers.cloudflare.com/workers/runtime-apis/bindings/service-bindings/)
and their fixed properties select each caller's capabilities. An argument,
browser profile, user-provided connection ID or URL cannot do so. Access
validates the owner at the edge. The Worker validates the signature, issuer,
owner, audience and expiry independently. It accepts a dedicated browser
audience for enrollment and a different audience for MCP. The managed
extension needs its own authenticated transport to Pateat's entrypoint.

Rust and WebAssembly do not hide secrets from their hosts. Trust includes the
enrollment page and its publisher, the managed transport, Pateat, Vault and
the principals that can change their code or bindings. A credential able to
deploy both Workers is powerful enough to change both boundaries. A standard
provider sync token may also authorize upstream writes. Using the
[provider's API scope](https://github.com/bitwarden/server/blob/1115778cd68190375a909d700483ba70c0d7e9bd/src/Api/Startup.cs#L111-L116)
only for sync does not make it read-only.

Initial setup trusted a dedicated GitHub-hosted production runner for
the lifetime of each provisioning job. The jobs generated key material in
memory and attempted separate writes to Vault and Sync. Readback confirmed
both bindings. No check, build, release or other workflow received the key
values. The release process uses only the
[binding names](management.md#deployment-and-recovery).

A site can observe filled values. A browser operator may also reuse a session.
Keeping the master password out of AI tools depends on never enrolling in the
managed browser or storing that password in an ordinary login. These limits
apply even if a future MCP tool returns no secret strings.

## Enrollment and freshness

One installation has one connected account. The enrollment flow in
[registration.mjs](../enrollment/registration.mjs) is separate from Pateat.
The [lower-level unlock test](../tests/enrollment.test.mjs) retains the
standalone owner comparison. The
[full HTTPS test](../tests/owner-connection.test.mjs) exercises the Worker
builds, browser and encrypted durable state with a simulated provider.

1. Issue a fresh four-minute challenge for the server that the owner selects: a
   region of Bitwarden's cloud or the exact HTTPS origin of a
   [Vaultwarden server](management.md#a-vaultwarden-server). The ticket holds
   that server, and nothing changes it later. Bind all requests to the same
   connection, grant ID, role, step and expiry. Each private Worker creates its
   own P-256 recipient. Store pending private material under separate keys. The
   [protection profiles](../workers/protection.mjs) use the maintained JOSE
   library, ECDH-ES and A256GCM for delivery, and direct A256GCM at rest.
   Recipient encryption alone cannot establish the sender's identity. The owner
   application, its publisher and the authenticated bindings are trusted.
   Reserve each step durably before a provider request.
2. Derive the verifier and open the user symmetric key in a disposable
   Worker in the owner's browser. The approved hosted flow relays the
   verifier and any one-time codes through Sync during sign-in. Neither
   is stored. The plaintext password never enters a server request. A
   password verifier can authorize a login. This is an explicit trust in
   Sync. The browser separately seals the provider session for Sync and
   the user key for Vault. The user ID, email, account version, connection,
   server and initial record digest must agree. Reject a changed digest
   during activation even when the change would be allowed later.
3. Sync and Vault use separate SQLite Durable Objects and protection keys.
   A single conditional update advances a local generation. There is no
   cross-object transaction. Neither half can serve a read alone. Confirm
   both halves, full initial SDK verification and current owner revision
   before reporting success. An interrupted activation either gets cleared
   or needs explicit revocation. Unused pending material expires. No full
   snapshot is kept in either database.
4. Ordinary edits flow into reads automatically. The bound Sync service
   is trusted for freshness. It obtains a complete account directly from
   the pinned provider over HTTPS on each read, commits replacement tokens
   before proceeding and denies ambiguous token reuse. It accepts no
   caller-provided ciphertext or digest. A lost refresh can require new
   enrollment. Canonicalize unordered sets before hashing and paging.
   Retain display order in fields, URIs and other ordered data. Commit a
   fresh random source ID in the protected Sync row with every changed
   digest, before the response leaves Sync. Token rotation alone keeps
   the ID. This distinguishes A → B → A even if Vault loses the reply
   for B, cannot open it or has another read in flight. A malformed
   response or expired read claim also retires old selections. A temporary
   outage blocks release until a successful fresh check.
5. Vault checks the original identity, account key material, KDF, security
   version and organization keys. A differing account or key state stops
   use. For an ordinary change Vault verifies every supported cipher and
   the current Sync digest and source ID before publishing a new, random
   snapshot ID by conditional write. A return to identical bytes still
   invalidates older handles after an intervening change. Reject malformed
   items and unknown key ownership. Unsupported kinds contribute only to
   a coverage count.
   The managed Pateat path requires complete admission.
6. For management, open one requested page of at most 64 supported items
   or a selected record. A [managed scan](#managed-pateat) can prepare
   all metadata pages together. Recheck both generations, the exact digest
   and revocation before returning. Never serve a cached previous snapshot
   on failure. Vault retains no decrypted items across reads. Automatic
   propagation trusts the deployed Sync code to report the current response.
   The provider supplies no independent signed proof of freshness.

### Revocation and exposure

Revoke both records with conditional writes, advancing each generation even
when clearing an empty half. A delayed request cannot restore an older
generation. Verify a cleared state at both Workers. An Access logout, MCP
disconnect, provider session termination and sign-out from a website affect
different sessions. The two databases do not protect against a coordinated
restore of both old generations and keys. Follow the
[recovery procedure](management.md#deployment-and-recovery) before a restore.
Terminate affected managed sessions separately.

After an ordinary website logout
[Pateat can log in again](https://github.com/risu729/pateat/blob/210f6d02b0bb616fa022246a13908800dcd382c4/docs/adr/0062-log-in-again-after-a-logout.md?plain=1#L183-L233)
according to policy. It must respect a pause, manual lock or disabled
connection.

| Hypothetical exposure | Consequence and response |
| --- | --- |
| Management Worker or enrollment publisher | Assume exposure of all permitted reads. A changed publisher could also tamper with the next registration page. Disable access, revoke sessions and verify code and configuration before reconnecting. |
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

[Private registered reads](../workers/vault/managed.mjs) use the same
protected account and freshness checks as management. The
[PateatHost entrypoint](../workers/vault/host.mjs) serves them to one consumer,
the browser host, whose binding must carry the properties `lustret` and
`pateat-v1`. No Worker has that binding yet. The `Pateat` entrypoint requires
the isolated comparison authority and answers nothing in production. Neither MCP
may supply a session or obtain a catalog.

The host authenticates the launch before it calls Vault:

1. At launch, `session()` returns the enrolled user, the enrollment generation
   and either the cloud `region` or the origin of the Vaultwarden `server`. The
   host keeps them in its own launch record with a random launch ID.
2. `request(session, body)` takes exactly `launchId`, `userId` and
   `keyGeneration` from that record, and the body that the extension sent. The
   body names one operation and its inputs. A user, connection or revision
   inside those inputs is only compared with the session. `exchange` and
   `usernames` answer in one message.
3. `scan` answers `unchanged` or a scan ID. The extension then sends each `page`
   request and `finish`, which confirms once more and returns the revision. The
   pages stay in Vault's memory, without the account's ciphertext. A scan ends
   after 15 seconds, on any failure, when its launch starts another and on
   `end(launchId)`.

Sync refuses a provider read while another runs. Vault therefore gives all reads
of the account their turn, including management. A read whose caller has left
keeps its turn until the provider read ends. Up to eight scans can be open at
once, each launch can have four unanswered requests and the account 32. A scan's
15 seconds include the time its pages wait for a turn. `end` neither cancels a
request nor blocks one that waits or comes later. The host must check the launch
before it calls Vault and again before it releases the reply.

A refused or failed call answers without a reason: `end` with `false`, the
others with `null`. A new enrollment needs a new launch.

- A cold or changed scan requests one provider sync, admits the complete account
  and opens every cipher together. Close the provider before delivering
  metadata. Pages use the existing wire with up to 64 items, 1 MiB of
  serialized item data and 2 MiB per reply. Confirm both stores before
  each release and after the consumer finishes. A failed, incomplete or
  replayed scan yields no reusable revision. Retire an old selection even
  when the new catalog cannot fit the transfer limits.
- Only the trusted extension may reuse a complete admitted catalog, in
  memory for the current session. Check all active connections before the
  next choice, including a default, a sole candidate or no match. A fresh
  provider read must confirm the same enrollment, snapshot and complete
  input digest before Vault can avoid reopening and resending a catalog.
  The comparison value grants no authority. Keep the extension's own
  metadata check. Any disagreement under the same generation is an error.
  Change the comparison version or invalidate held catalogs when the
  projection changes without a corresponding change to provider data.
- Request fields, current codes and assertions separately, except for the
  grouped usernames below. Pull again,
  refuse a changed selection and confirm before releasing a result.
  Discard a code that has left its time window. Re-select after a change.
- Pateat compares the usernames of up to 32 candidates for a page. The owner
  asked on 2026-12-23 to make this faster while keeping every check. A group of
  username requests shares two provider reads, one before and one after. Both
  must find the same enrollment, snapshot and complete input digest, or no
  username is released. Vault opens only the selected ciphers together. Each
  request keeps its own ID and is validated as before. The group accepts no
  other field, code or assertion.
- A failed refresh never permits fallback to
  held data. The implementation currently covers one registered connection.
  Multi-account choice and the authenticated transport still need integration
  tests.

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

## Shared packages

[The managed client](../packages/client) is an independent TypeScript
adapter around the Rust wire validator. It accepts an authenticated exchange
from its host. It has no provider dependencies, remote endpoint, persistent
store or key. The returned payload still needs the consumer's domain checks.

[The provider](../packages/provider) owns the local protocol, transport,
account mapping, vault access and credential operations migrated from Pateat.
The local extension uses the browser SDK for its own login and unlock. The
separate Vault WASM module reopens prepared snapshots with existing keys.
Public declarations expose only the operations and data the caller needs.
Tests verify those types against the installed upstream SDK.

Managed consumers import only the metadata, WebAuthn and field-evidence
helpers they need. The extension owns destination authorization, settings,
account choice and browser interaction. Vault still checks each request and
assembles the signed result. Sync imports only the protocol and transport
code it needs. No provider SDK belongs in Sync, MCP or the managed client.

[The pinned Pateat revision](../scripts/reference.mjs) is a compatibility
oracle. Only the test and measurement bundles resolve its imports. A release
build has no dependency on Pateat. The [release process](npm-release.md)
publishes both packages at one semantic version through GitHub OIDC.

## Recludat MCP and changes

The [management contract](management.md#tool-contract) implements
`search_items`, `get_item` and `list_folders`. The MCP Worker owns policy. Use
read-only schemas and a dedicated binding. No client can select raw passwords,
hidden values, secret links, history, TOTP seeds, full card numbers, security
codes or private keys. Cards show only the
[first six and last four digits](management.md#card-numbers). Notes, URL
queries, identity documents and other ordinary values can contain sensitive
data. Never search a secret as a yes/no oracle.

A separate write path is proposed. No management tool can mutate an item.
Automatic synchronization of Bitwarden changes is a read operation.
Do not reuse the read binding or treat its owner grant as approval to write.
The [client gap list](https://github.com/risu729/recludat/issues/11)
tracks the individual operations.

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

Start with a save-only login using a generated password. Allow length and
character classes with bounds and reject impossible policies before creation.
Use a separate site-registration flow for filling. An append must preserve
every existing field. Hold it if the provider requires a full replacement
and cannot protect concurrent edits. Permit folder creation, movement,
archiving, trash and restoration only through distinct typed operations.
Keep permanent deletion, full item replacement and overwrites on hold.
[Bitwarden history](https://bitwarden.com/help/password-and-generator-history/)
can contain old passwords and hidden values. It is limited and cannot
restore an arbitrary item. Vaultwarden
[stores the history supplied by the client](https://github.com/dani-garcia/vaultwarden/blob/6ed6921cc2b0e03b4d74189574d2a5e71c512e97/src/api/core/ciphers.rs#L560-L582).
The [isolated tests](research/README.md#vaultwarden-personal-item-updates)
also found that moves and archives can leave the item revision unchanged.
Check the full current state and reconcile even an unsuccessful response.
Start with one explicitly selected item per operation.
The write approval UI, result reconciliation, protected recovery and the
managed browser transport remain open.
