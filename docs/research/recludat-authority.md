# December 16–20, 2026 · Access, revocation and compatibility

These decisions follow the [provider comparison](recludat-alternatives.md)
and [two-host measurements](2026-12-15.md). The [current design](../design.md)
records the resulting boundaries. Alternatives below are identified as
proposals. The times are in JST. None of the source reviews enrolled a real
account, enabled a new service or tested a live provider.

## December 16 · What each browser operation means

At 04:27 the operating decision allowed the existing Pateat flow in every
authorized Browser MCP session. Pateat continues to decide matching, item
selection and filling, including existing exclusions. No additional MCP
allowlist or initial site block was proposed. Access to Browser MCP grants
neither direct vault access nor permission to return secrets in tool results.

A named profile can preserve authenticated sessions. The original host
proposal allowed authorized clients that know the profile ID to share it,
with one writer at a time. Tabs, work files and running state belong to the
current task. A profile ID cannot establish a vault identity. A new profile
can follow an incompatible snapshot. A reset must remain distinguishable
from expiry, deliberate logout, revocation or an unavailable credential.

At 04:44 the browser model kept ordinary page visibility during autofill.
A stricter proposal to restrict observation while filling was set aside.
The policy cannot guarantee secrecy after a credential reaches the page.
Multiple candidates, additional fields, TOTP and passkeys remain required
for compatibility. Report an unsupported condition without silently
switching account or vault. A site may require separate human verification.
When normal browser actions cannot complete a sign-in, report the reason.
A same-screen handoff was deferred.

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
[Pateat can log in again](https://github.com/risu729/pateat/blob/210f6d02b0bb616fa022246a13908800dcd382c4/docs/adr/0062-log-in-again-after-a-logout.md#L183-L233)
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

### Two private deployments

At 06:31–06:38 the provider boundary settled on two private deployments in
Cloudflare. The public browser service is a separate application. The
upstream may remain Bitwarden Cloud. A migration to Vaultwarden and a
decryptor outside Cloudflare are unnecessary. A separate automation account
with an independent key was left for consideration after a possible provider
migration.

- Sync holds provider access and refresh tokens and encrypted records.
  A per-connection DO could serialize concurrent refresh, revision and
  `GET /sync` requests. The design did not require Cloudflare Queues.
- Vault protects the USK and its wrapping material. Sync must have no way to
  request arbitrary decryption. Expose only
  [named RPC methods](https://developers.cloudflare.com/workers/runtime-apis/bindings/service-bindings/rpc/)
  for each caller.
  [Worker secrets](https://developers.cloudflare.com/workers/configuration/secrets/)
  are scoped to the Worker. Two classes in one Worker would share those
  capabilities.
- Changing a
  [Worker and its bindings](https://developers.cloudflare.com/workers/authorization/workers/#bindings)
  can provide indirect access to resources even when the deployer lacks direct
  R2 or D1 permissions.
  [Individual Workers Editor](https://developers.cloudflare.com/workers/authorization/workers/)
  narrows the deployment targets. The review did not establish that it could
  prevent adding every other same-account binding. Common deployment authority
  and control of the Cloudflare account remain trusted. A token able to deploy
  both Workers can change both. A recommendation to isolate deployment
  principals addressed a stronger threat model.
- The review compared the official Bitwarden browser release 2026.11.1 and
  the existing Pateat extension. Both decrypted locally. The Pateat API
  did not hold Bitwarden decryption keys or decrypt the vault. It could see
  temporary codes it received. The private Vault adds an explicit new
  decryption principal.

The initial release accepts that compromise of Vault with access to both
the USK and all matching records could require replacement of all affected
credentials. The later decision to trust a whole-vault Pateat client also
extends that risk to the authorized intermediary and extension. Vault is
not expected to independently prove that a tab exists or a browser action is
legitimate. Splitting the response into pages changes transfer size only.

### What a more restrictive client would need

The 06:45 review considered a separate authorizer and ciphertext broker.
At 06:55 this was excluded from initial read operations. A self-asserted
request for any item could still enumerate the vault even if a different
Worker signed each short-lived grant.

For a future restricted client, independent policy or authenticated browser
evidence must actually exclude some items. An authorizer could bind the
client, recipient, observed origin, item, operation, fields, request digest,
revision, policy epoch, expiry and nonce. A broker on the storage side would
verify and atomically consume the grant before returning exactly one record.
Vault could call a narrow redemption method without the power to mint
grants, list records, call `/sync` or access the storage namespace.

A whole vault stored in one object defeats per-object restrictions. R2
`object-read-only` can include listing. Consider a narrow call to the storage
owner or an
[exact object and action grant](https://developers.cloudflare.com/r2/api/s3/temporary-credentials/#permitted-operations).
Encrypted usernames and URLs make selection difficult without a separately
maintained index or a vault with a different key. Even then an exposed USK could
decrypt earlier copies and all fields of a released record. A broker with bulk
bindings could still disclose the ciphertext collection.

[Pateat checks the sender, frame, document and effective origin](https://github.com/risu729/pateat/blob/210f6d02b0bb616fa022246a13908800dcd382c4/docs/architecture.md#L79-L94).
One proposal had an enrolled extension send that evidence to an independent
authorizer. A signed envelope could pass through Vault if it covered method,
body and destination.
[DPoP by itself](https://www.rfc-editor.org/rfc/rfc9449.html#section-11.7) does
not cover the request body. First-use replay requires an independent one-use
ledger, recipient proof and retries bound to that recipient. Neither a signed
claim by an arbitrary client nor its Origin header proves an open page. An owner
may authorize a particular client and operation independently of any website. A
site-bound grant needs trusted evidence and an independently trusted
origin-to-item mapping. Accepting Vault's own mapping would defeat the
separation.

### Placement and capacity

Placing both Workers together in another account would only isolate them from
the browser account. The
[normal RPC documentation](https://developers.cloudflare.com/workers/runtime-apis/bindings/service-bindings/rpc/)
described same-account calls. A
[reference to cross-account bindings](https://developers.cloudflare.com/workers/cache/cache-keys/#custom-keys-apply-to-same-account-calls-only)
did not verify this particular RPC path.
[Native R2 bindings](https://developers.cloudflare.com/r2/examples/aws/s3mini/#cloudflare-workers)
had a same-account constraint. Fixed HTTPS with independent authentication was
considered for a future account boundary. At 14:00 the decision was to keep
[private service bindings](https://developers.cloudflare.com/workers/runtime-apis/bindings/service-bindings/)
in one account, without a public hostname or a direct connection from an
ordinary desktop extension.

The following were planning limits reviewed at the time. Recheck them
when choosing persistence or a plan.

| Resource | Limit or qualification |
| --- | --- |
| [Worker isolate](https://developers.cloudflare.com/workers/platform/limits/#memory) | 128 MB including WASM. Linear memory observations omit other allocations. |
| [Worker bundle](https://github.com/cloudflare/cloudflare-docs/blob/4f66b5edd850a69aa368d5ce5ad8e64f6df0d94c/src/content/docs/workers/platform/limits.mdx#L271-L277) | 64 MiB uncompressed. The cited revision listed no gzip ceiling. |
| Workers Free | 10 ms CPU per request and 100,000 requests per day. Measure full sync and decryption before selecting a tier. |
| [SQLite DO](https://developers.cloudflare.com/durable-objects/platform/limits/#sql-storage-limits) | 8 MB per row or BLOB. A large full sync must span storage units. |
| [Pateat HTTP transport](https://github.com/risu729/pateat/blob/ff2630791046db2e875da2d0c6613d57d86cd1c4/packages/bitwarden/src/transport.ts#L33-L45) | Default response limit of 16 MiB. This differs from the local record cap with the same numerical value. |

A light authorizer or command handler might fit
[SQLite DO pricing](https://developers.cloudflare.com/durable-objects/platform/pricing/).
An [R2 subscription](https://developers.cloudflare.com/r2/get-started/) and its
Standard free allowance are separate considerations.
[Containers](https://developers.cloudflare.com/containers/platform/pricing/)
require a paid plan. No account or plan changes were implied by the comparison.

On December 17, the
[Worker federation announcement](https://developers.cloudflare.com/changelog/post/2026-12-16-federated-credential-bindings/)
added an option for authenticating a Worker to an external service. A
`federated_credentials` binding can keep credential material out of the code
while leaving the granted API operations usable. An `oidc_tokens` binding
exposes a short-lived JWT to the code. A workload identity could help
authenticate a future cross-account HTTPS caller. It cannot restrict a
compromised whole-vault application or verify which website was opened. The
private binding decision remained unchanged.

## December 16–20 · Admission and recovery

The earlier
[automatic sync policy](https://github.com/risu729/pateat/blob/210f6d02b0bb616fa022246a13908800dcd382c4/docs/adr/0025-automatic-vault-sync.md)
used events and a five-minute alarm while running. The December 15 proposal
considered the same interval only during active use, with checks coalesced
within 60 seconds. The adopted direction checks freshness on each request.
Concurrent requests can share one in-flight refresh. A five-minute polling
interval or 60-second grace period cannot justify returning stale data.

After a one-time authenticated enrollment in the owner's browser, one
candidate stores protected sync authorization and verification state in
a DO, larger immutable encrypted generations in private R2 and a wrapped
account key at Vault. Only Sync would persist a changed refresh token.
A missing cache requires a full sync even when the revision matches.
An unknown or changed revision also requires full sync. Verify the
authenticated account, security floor, key generation, completeness and
decryption before atomically publishing a generation. Reject old results
after interruption, rollback, cancellation or key change.

Enrollment must stay outside the AI browser. Treat even a password-derived
authenticator as a credential. If required, send it from the owner browser
only to the designated authentication endpoint. Keep it out of AI tools,
logs and persistent storage. Do not run the password key derivation in a
Worker. After restart, valid protected enrollment can restore use without
the password. If durable authority is missing, rotated or revoked, another
owner authentication or unlock may be required.

## December 20 · Compatibility checkpoint

The first synthetic Rust comparison passed **19 of 22** cases. That was
the result at the design pause. Subsequent changes are separate evidence.

| Unsuccessful case | Finding |
| --- | --- |
| `uri-passkey` | Ordinary display and dedicated passkey retrieval returned different counts. |
| `passkey` | The same comparison mixed two different retrieval paths. |
| `reprompt` | The prototype rejected every item requiring another prompt. |

The
[ordinary projection](https://github.com/risu729/pateat/blob/55489b28cef475ff0e4fe70063ee6b4bf5778e24/packages/bitwarden/src/local-crypto.ts#L557-L572)
can omit passkeys. Compare credentials through the dedicated selection and
[signing path](https://github.com/risu729/pateat/blob/210f6d02b0bb616fa022246a13908800dcd382c4/docs/adr/0007-existing-passkey-assertions.md#L192-L208).
The
[default passkey policy](https://github.com/risu729/pateat/blob/55489b28cef475ff0e4fe70063ee6b4bf5778e24/apps/extension/src/passkeys/policy.ts)
permitted a selected assertion without fresh activation.
[UP and UV flags](https://github.com/risu729/pateat/blob/55489b28cef475ff0e4fe70063ee6b4bf5778e24/apps/extension/src/passkeys/assertion.ts)
cannot stand in for evidence of fresh human approval. Local
[reprompt behavior](https://github.com/risu729/pateat/blob/55489b28cef475ff0e4fe70063ee6b4bf5778e24/packages/contracts/src/settings/site-policy.ts)
depends on both the item and site. The remote flow omits re-entry while
preserving local settings.

At that checkpoint signature parity, enrollment, actual Worker-to-Worker
communication and writes were unverified. Compare the same synthetic
ciphertext in both implementations, sharing parser and cryptographic code
where possible. Check signed assertions against the expected origin,
relying party and challenge and reject mismatches. Valid signatures need
not be byte-identical. Detect missing candidates before selecting an
account. Distinguish an unavailable result from an empty match.

The engineering sequence starts with synthetic fixtures and private
Sync and Vault entrypoints. The browser MCP does not need to exist for
this work. Before a real account can be considered, require evidence for
each of the following.

1. Test in-browser enrollment, Argon2id and older formats, account and key
   generation checks, wrong-account and empty-vault cases, interruption,
   replay and password-free restart. Observe network, storage and logs.
2. Test which named entrypoints every caller can reach. Public pages,
   routers, Browser MCP and Recludat MCP must lack Pateat's catalog path.
   Neither public nor preview URLs may expose the Workers. Keep keys,
   provider tokens, vault contents and clear credentials out of MCP results,
   logs, errors, traces and browser snapshots.
3. Exercise missing initial state, partial storage, concurrent refreshes,
   delayed results, manual locks, logout, expiry, revocation, key changes,
   restart, rollback, extension updates and incompatible browser images.
   Compare unlock, sync and site use separately. Measure realistic capacity
   and failure behavior before adopting the storage scheme.
4. Keep local Pateat working. Compare managed matching, exclusions, policy,
   default choices, custom and linked fields, current TOTP, passkeys and
   actual autofill on a synthetic site. Check missing, repeated and mixed
   generations across pages, as well as errors from unsupported formats.
5. Before enabling management reads, test responses, search behavior and
   errors for unintended disclosure. Test management writes separately.

## Future management operations

The earlier proposal limited the extension to scoped candidates and
deferred writes. The December 20 decision allows the trusted Pateat client
to use the entire connected vault. It makes read and write operations a
goal for an independent Recludat MCP. The first synthetic implementation
still covers read and use. This does not grant MCP the extension's rights.

### Proposed tool responses

Resolve owner and connection through authentication. Check permission at
each entrypoint. Neither a tool name nor an argument can select a stronger
identity. Names and URLs identify candidates. Updates target an explicit
item ID and revision. Ambiguous results must never trigger an automatic edit.

| Operation | Proposed response | Constraints |
| --- | --- | --- |
| Search and details | Item ID, label, site, revision and optionally a masked username | Allowlist fields. Exclude arbitrary custom values, URL queries, notes, history and attachment bodies. Do not use secrets as search oracles. |
| Generate and use | Whether requirements were met, operation ID and fill outcome | Generate inside Vault, protect the pending value and bind its use to a destination. |
| Create or patch a login | Target, names of changed fields, status and committed revision | Reference a pending value. Distinguish ordinary edits, destination or matching changes and secret changes. |
| Disclose a saved password | Undecided | Decide an individual disclosure separately from bulk export. The proposed workflow needs neither. |

Changing a login destination could redirect an existing secret. Copying a
secret to a display field, unrestricted duplication, sharing, forwarding or
wholesale JSON replacement could bypass a disclosure policy. Require the
original target and explicit destination for any route change. Permission
to sign without a new prompt cannot authorize a vault edit.

Generate once per operation and check caller, connection, purpose, site,
account and expiry on use. Verify the target again in Pateat before filling
the same value into both password fields. Record website acceptance
separately from a successful fill and from vault persistence. Use the
original pending value to save a confirmed change. When the outcome is
unclear, look up the operation ID and verify the website or vault before
retrying. Preserve a protected owner-recoverable pending copy if only the
website changed. A short-lived fill grant may expire before recovery.
Revocation ends existing AI access. Dispose of the copy once confirmed
or resolved by the owner.

### Proposed command boundary

1. The owner independently approves a typed operation on one connection
   and item, its allowed fields, sealed change digest, base revision, key
   generation and expiry under a single command ID. Do not display a
   generated secret for approval. A changed request needs new authorization.
   Give preparation and commit distinct audiences.
2. Give the command handler a workload identity, an opaque approved ID or
   envelope and a limited receipt. It must have no USK, wrapping secret,
   grant-signing key, provider access or refresh token, personal API key,
   bulk ciphertext, R2 or DO namespace or cache binding. It cannot expose
   `/sync` or forward arbitrary HTTP requests.
3. Vault checks the latest complete item, keys, authorization and revision.
   Apply only the authorized delta and encrypt it.
   [LocalCipherView](https://github.com/risu729/pateat/blob/210f6d02b0bb616fa022246a13908800dcd382c4/packages/bitwarden/src/local-crypto.ts#L36-L42)
   omits item keys, attachment keys and passkeys. Using it to reconstruct a
   record could lose data. Abort when history, attachments, passkeys or unknown
   fields cannot be retained. The
   [SDK edit API](https://github.com/bitwarden/sdk-internal/blob/f946b437c9c99f1f598d5a22d0596a704538ffc4/crates/bitwarden-vault/src/cipher/cipher_client/edit.rs#L383)
   also requires authentication and state. A local round trip cannot establish
   server compatibility.
4. A provider connector verifies signed approval, target, prepared ciphertext
   digest, revision and one-time consumption. Only then may it attach a
   bearer to a fixed create or update endpoint. Keep the upstream body,
   decrypted data and bearer away from the handler. Without the USK the
   connector can verify byte identity but must trust Vault to have applied
   the right plaintext change.
5. Keep read and write identities, grants and schema versions independent.
   Reject unknown versions, conflicts, revocations and changes during key
   rotation. Record pending, confirmed, conflicting and unknown outcomes by
   operation ID. Re-fetch immediately before sending and use normal sync to
   verify the result. Reconcile an ambiguous create before any retry.

### Limits imposed by the provider

The examined
[Bitwarden Application policy](https://github.com/bitwarden/server/blob/1115778cd68190375a909d700483ba70c0d7e9bd/src/Api/Startup.cs#L111-L116)
used `ApiScopes.Api` for both
[sync](https://github.com/bitwarden/server/blob/1115778cd68190375a909d700483ba70c0d7e9bd/src/Api/Vault/Controllers/SyncController.cs#L95-L125)
and
[cipher reads and writes](https://github.com/bitwarden/server/blob/1115778cd68190375a909d700483ba70c0d7e9bd/src/Api/Vault/Controllers/CiphersController.cs#L315-L399).
Shortening or reissuing `api offline_access` does not make it item-specific,
read-only or write-only. The
[Privileged Controls scope](https://github.com/bitwarden/server/blob/1115778cd68190375a909d700483ba70c0d7e9bd/src/Api/Startup.cs#L152-L156)
serves a different purpose. A compromised connector holding a normal provider
bearer could still request a bulk sync.

The reviewed server
[checked LastKnownRevisionDate](https://github.com/bitwarden/server/blob/1115778cd68190375a909d700483ba70c0d7e9bd/src/Core/Vault/Services/Implementations/CipherService.cs#L1022-L1035)
with a one-second tolerance and skipped the check when absent.
[Checking and saving](https://github.com/bitwarden/server/blob/1115778cd68190375a909d700483ba70c0d7e9bd/src/Core/Vault/Services/Implementations/CipherService.cs#L202-L209)
were separate operations. This falls short of atomic compare-and-swap. Even a
fresh fetch cannot rule out a concurrent change by another client. If the
operation cannot be reconciled safely, request an owner decision.

Before enabling writes, exercise generation through recovery on synthetic
data, checking that the AI receives no plaintext. Include destination
changes, approval reuse, concurrent edits, site-only success, interrupted
connections, duplicate creation, revocation, history and unknown fields.
Open choices include approval scope and UI, password disclosure, recovery
retention and procedure, protected key storage, independent revocation,
managed transport and the final shared package structure. A dedicated
write entrypoint inside Sync and a separate Worker were both considered.
Deletion, sharing and changes to organization items require separate scope.
