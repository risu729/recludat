# December 14–16, 2026 · Recovering an unattended browser

This record follows the experiments and source reviews that led to the
[Recludat design](../design.md). Times are in JST unless stated otherwise.
The findings about upstream projects describe the revisions examined then.
The [Worker and browser measurements](2026-12-15.md) have their own pins.

## December 14 · Local Pateat baseline

[Pateat issue 2055](https://github.com/risu729/pateat/issues/2055) raised a
practical question. What can a fresh Chrome profile recover once the owner has
approved an unattended environment? At
[939facc](https://github.com/risu729/pateat/blob/939facc85ce3ec1fcb0755f657dc3300a6f7d578/packages/bitwarden/src/local-unlock.test.ts)
the following suites passed on Windows with Node 26.15 and Vitest 5.1.2.

| Suite | Files | Passed |
| --- | ---: | ---: |
| Extension vault and connections | 10 | 658 |
| Bitwarden package, local-crypto, local-unlock and account | 3 | 305 |

The real SDK processed synthetic v1, v2 and organization records. The suites
included offline checks. Cloudflare recovery and real account sign-in were
outside this run.

### What survives a restart

1. [Device enrollment](https://github.com/risu729/pateat/blob/939facc85ce3ec1fcb0755f657dc3300a6f7d578/services/api/src/routes/pair.ts)
   checked the owner through Access and the extension origin, then associated a
   device with a settings profile.
   [Device authentication](https://github.com/risu729/pateat/blob/939facc85ce3ec1fcb0755f657dc3300a6f7d578/services/api/src/auth.ts#L53-L78)
   also checked revocation. The
   [device model](https://github.com/risu729/pateat/blob/939facc85ce3ec1fcb0755f657dc3300a6f7d578/docs/architecture.md#device-enrollment)
   expired unused devices after 90 days. Registering a device at every launch
   would accumulate registrations. The first proposal was to associate one
   approved logical device with an authenticated managed environment and test
   expiry, concurrent reuse and profile mix-ups.
2. [Timeout settings](https://github.com/risu729/pateat/blob/939facc85ce3ec1fcb0755f657dc3300a6f7d578/docs/architecture.md#L998-L1016)
   could sync. Vault connections stayed on the device.
   [Settings export](https://github.com/risu729/pateat/blob/939facc85ce3ec1fcb0755f657dc3300a6f7d578/docs/adr/0040-running-without-the-service.md#L236-L250)
   omitted the vault. Both
   [restore and unlock](https://github.com/risu729/pateat/blob/939facc85ce3ec1fcb0755f657dc3300a6f7d578/apps/extension/src/vault/manager-snapshots.ts#L245-L355)
   required accepted encrypted state. The failure cases included
   `cache-missing`, `auto-unlock-disabled` after sign-out and `vault-locked`
   when restoration lacked a valid unlock. Offline unlock used owner input and
   the stored state. A new profile needed a
   [new sign-in](https://bitwarden.com/help/understand-log-in-vs-unlock/),
   potentially with another factor.
3. Under
   [the local storage policy](https://github.com/risu729/pateat/blob/939facc85ce3ec1fcb0755f657dc3300a6f7d578/docs/adr/0075-vault-lock-and-timeout.md#L38-L67),
   an active connection with timeout set to Never could keep a usable user key
   in IndexedDB alongside the encrypted cache. Other modes held the unlocked key
   in
   [session storage](https://developer.chrome.com/docs/extensions/reference/api/storage#property-session),
   subject to loss on restart or extension update. Changing the timeout could
   not recreate a missing key. Site reprompt settings were independent.
4. [Provider sessions](https://github.com/risu729/pateat/blob/939facc85ce3ec1fcb0755f657dc3300a6f7d578/docs/adr/0008-durable-provider-sessions.md)
   had a separate lifetime.
   [Automatic sync](https://github.com/risu729/pateat/blob/939facc85ce3ec1fcb0755f657dc3300a6f7d578/docs/adr/0025-automatic-vault-sync.md#L55-L85)
   required an enabled connection, an unlocked vault and a usable or renewable
   provider session. The extension
   [refreshed expiring credentials](https://github.com/risu729/pateat/blob/939facc85ce3ec1fcb0755f657dc3300a6f7d578/apps/extension/src/connections/sessions.ts#L68-L85)
   when possible and
   [verified fetched records](https://github.com/risu729/pateat/blob/939facc85ce3ec1fcb0755f657dc3300a6f7d578/apps/extension/src/connections/setup.ts#L489-L518)
   with the unlocked key.
   [Authentication failure](https://github.com/risu729/pateat/blob/939facc85ce3ec1fcb0755f657dc3300a6f7d578/apps/extension/src/connections/setup-sync.ts#L86-L150)
   could require another sign-in while old data remained locally readable. A
   successful unlock alone says nothing about freshness or current access.

For modern personal items, the
[Bitwarden key hierarchy](https://bitwarden.com/help/bitwarden-security-white-paper/)
uses a password-derived key with account-specific parameters to open a random
user symmetric key (USK). The USK opens item keys that decrypt item data. A
retained USK can open corresponding encrypted data across sites. The USK alone
cannot sign in to fetch new records. Changing the master password and
[rotating the account key](https://bitwarden.com/help/account-encryption-key/)
are separate operations.

### Options for a disposable browser

Unattended recovery after discarding the browser needs durable authority
somewhere. A reusable encrypted copy still requires an unlock. These options
were evaluated by reviewing the code and platform specifications.

- Keep the signed-in profile for its lifetime and repeat owner sign-in on
  replacement. This meets the original local model while that profile lives.
- A
  [Cloudflare Container snapshot](https://developers.cloudflare.com/containers/guides/snapshots/)
  stores the filesystem for the same image version and excludes process memory.
  Under Never it could copy a reusable key, conflicting with
  [Pateat's backup boundary](https://github.com/risu729/pateat/blob/939facc85ce3ec1fcb0755f657dc3300a6f7d578/docs/architecture.md#L389-L409).
  [R2 FUSE](https://developers.cloudflare.com/containers/examples/r2-fuse-mount/)
  also lacks full POSIX semantics for a live Chrome profile. Read-only extension
  assets do not make profile storage read-only.
- Store encrypted records in
  [R2](https://developers.cloudflare.com/r2/reference/consistency/) and track
  generation, revocation and exclusive access in a Durable Object (DO). Pateat's
  [record limit](https://github.com/risu729/pateat/blob/939facc85ce3ec1fcb0755f657dc3300a6f7d578/apps/extension/src/vault/record.ts#L10-L14)
  was 16 MiB and the SQLite DO
  [row limit](https://developers.cloudflare.com/durable-objects/platform/limits/)
  was 8 MB. Copying one entire record into one row would exceed the latter in
  the worst case. A versioned format and a separate source of unlock authority
  would still be required.
- An explicitly enrolled managed environment could retain revocable unlock
  authority.
  [Worker secrets](https://developers.cloudflare.com/workers/configuration/secrets/)
  are readable by Worker code.
  [Container environment variables](https://developers.cloudflare.com/containers/examples/env-vars-and-secrets/)
  have a different scope. Supplying the master password to either would expand
  trust.
  [Chrome managed storage](https://developer.chrome.com/docs/extensions/reference/api/storage)
  was a candidate for nonsecret configuration only. No integration was found in
  that Pateat revision.

[Chrome origin isolation](https://developer.chrome.com/docs/extensions/develop/concepts/storage-and-cookies)
protects extension storage from ordinary pages. Values filled into pages and
authenticated pages remain observable. An
[extension debugger](https://developer.chrome.com/docs/extensions/reference/api/debugger)
has restrictions. Browser-wide debug access can include
[extension targets](https://developer.chrome.com/docs/extensions/how-to/test/end-to-end-testing).
The
[Chromium threat model](https://chromium.googlesource.com/chromium/src/+/main/docs/security/faq.md)
excludes arbitrary code running as the same OS user. Restrict the controller to
approved ordinary tabs, keep profiles and unrestricted browser debugging outside
generated code and consider the authority of the
[process executing that code](https://github.com/browser-use/browser-use/blob/b9e14693e63f32154d30ba1959d7f83ac35800ab/browser_use/mcp/cli_mcp.py#L986-L1024).
A separate process or a JavaScript isolate alone does not define the permitted
operations.

## December 15 · Moving authority out of the profile

The next review used Pateat at 66429eb. It separated three prerequisites
for accepting the first browser operation. The temporary device must have
settings, the vault must be usable, and sync authorization and freshness
must be verified online. Website login remains a separate outcome.

### Why cloning a signed-in profile was rejected

A copy of the
[pairing token](https://github.com/risu729/pateat/blob/66429eb9f5f3293c7ab01abaab9e32ca8d52f921/services/api/src/auth.ts#L49-L78)
represents the same device. The proposed replacement separated the settings
profile from a short-lived device identity per run. That identity alone grants
no Bitwarden access. The
[encrypted record](https://github.com/risu729/pateat/blob/66429eb9f5f3293c7ab01abaab9e32ca8d52f921/apps/extension/src/vault/record.ts#L41-L66)
includes identity and security information.
[Provider session records](https://github.com/risu729/pateat/blob/66429eb9f5f3293c7ab01abaab9e32ca8d52f921/apps/extension/src/connections/session-record.ts#L12-L83)
include an access token, a refresh token when issued and account state. The
[refresh request](https://github.com/risu729/pateat/blob/66429eb9f5f3293c7ab01abaab9e32ca8d52f921/packages/bitwarden/src/transport.ts#L249-L273)
did not repeat the original `deviceIdentifier`. The reviewed
[Bitwarden identity server](https://github.com/bitwarden/server/blob/30df7d75f582b0fbc43649a4ee1cbba12a39b41d/src/Identity/IdentityServer/ApiClient.cs#L11-L21)
used `TokenUsage.ReUse`. There was no basis for relying on one refresh
automatically invalidating the other copy. Other deployments and compatible
servers can behave differently.

[Refresh serialization](https://github.com/risu729/pateat/blob/66429eb9f5f3293c7ab01abaab9e32ca8d52f921/docs/adr/0008-durable-provider-sessions.md)
covered one database. Copies could share authorization while their verification,
logout and sync histories diverged. Even after a sync refusal, an old copy might
open local ciphertext.
[Automatic sync](https://github.com/risu729/pateat/blob/66429eb9f5f3293c7ab01abaab9e32ca8d52f921/docs/adr/0025-automatic-vault-sync.md#L55-L82)
did not guarantee a check at startup. A managed launch should refresh if needed,
check the revision, synchronize when required, verify decryption and apply
settings before use. A 401, revocation, key mismatch or manual lock stops
unattended use. Retry a transient network failure without releasing stale data.

One intermediate proposal kept versioned, encrypted recovery state per owner and
connection, independently of browser profile IDs. A single DO would serialize
updates and reject obsolete generations. The extension would talk directly to
Bitwarden, with only the updating run receiving the refresh token. A private
object and an independent wrapping secret could separate storage. An actor able
to access both would still hold decryption authority. This would have changed
the
[secret storage policy](https://github.com/risu729/pateat/blob/66429eb9f5f3293c7ab01abaab9e32ca8d52f921/docs/architecture.md#L389-L409).
Neither reusable keys nor long-lived tokens should enter profiles, images,
shared files or MCP arguments.

Fourteen previous profile trials concerned test cookies and similar state in the
same environment. They established no vault recovery result. The
[pre-release compatibility policy](https://github.com/risu729/pateat/blob/66429eb9f5f3293c7ab01abaab9e32ca8d52f921/docs/development.md#compatibility-before-release)
also gave no guarantee that an extension update could read an old recovery
format. A proposal to migrate a cleanly stopped, secret-free managed profile
across images would have required testing a copy, switching only after a new
snapshot succeeded and preventing old code from reopening a newer format. The
later decision uses compatible named snapshots as a cache. An incompatible image
starts a fresh generation under the same profile ID. Extension-only and
Worker-only updates do not automatically invalidate compatible state.

### Pre-sync and extension identity

A second proposal started sync alongside Chrome launch. A connection DO would
compare authentication generations before persisting refresh results. Only Sync
would handle access and refresh tokens. It would map responses through the
[account mapper](https://github.com/risu729/pateat/blob/66429eb9f5f3293c7ab01abaab9e32ca8d52f921/packages/bitwarden/src/account-map.ts#L53-L118)
using a fixed provider, match the account to the authenticated response and
retain the verified security floor. Startup could reuse the same verified
generation. Final readiness would still depend on the consumer's validation and
policy.

An early design sent an encrypted account and a wrapped key to the extension. It
considered a short-lived
[startup credential](https://developers.cloudflare.com/containers/api/durable-object-container/)
kept only in the launcher's memory, a
[Native Messaging](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging)
host restricted to the fixed Pateat extension ID and a one-use ticket.
Host-to-Chrome messages were limited to 1 MB while a vault record could reach 16
MiB. A dedicated HTTPS POST and
[outbound interception](https://developers.cloudflare.com/containers/configuration/outbound-traffic/)
would carry the larger response. The ticket would bind an ephemeral recipient
key to the connection, launch generation and expiry. Native Messaging alone
cannot protect an operating system under hostile control.

The prototype plan would have reused
[post-map sync](https://github.com/risu729/pateat/blob/66429eb9f5f3293c7ab01abaab9e32ca8d52f921/apps/extension/src/connections/setup-sync.ts#L132-L268),
[PreparedBitwardenAccount](https://github.com/risu729/pateat/blob/66429eb9f5f3293c7ab01abaab9e32ca8d52f921/packages/bitwarden/src/account-types.ts#L19-L51)
and
[vault acceptance](https://github.com/risu729/pateat/blob/66429eb9f5f3293c7ab01abaab9e32ca8d52f921/apps/extension/src/vault/manager-snapshots.ts#L21-L126)
after pairing, fetching settings and registering the connection. Initial
enablement required explicit approval, followed by preservation of existing
settings. The extension would verify identity and generation, decrypt, write
records, build the catalog, adopt policy and commit the revision. Managed keys
would stay session-only even across
[settings changes](https://github.com/risu729/pateat/blob/66429eb9f5f3293c7ab01abaab9e32ca8d52f921/apps/extension/entrypoints/background.ts#L171-L196).
Existing
[automatic check triggers](https://github.com/risu729/pateat/blob/66429eb9f5f3293c7ab01abaab9e32ca8d52f921/apps/extension/src/connections/setup.ts#L141-L202)
would query the Worker for newer generations without writing provider
credentials into the extension. That plan still placed a usable key in Chrome.
The later managed design keeps the USK in Vault and returns only operation
results.

[Existing pairing](https://github.com/risu729/pateat/blob/66429eb9f5f3293c7ab01abaab9e32ca8d52f921/services/api/src/access.ts#L136-L178)
combined Access with an exact extension origin. A permitted GET may omit Origin.
The review considered POST only, rejecting absent, null, multiple or unexpected
origins and redirects.
[Ordinary Fetch](https://fetch.spec.whatwg.org/#forbidden-request-header)
restricts setting Origin. Privileged
[webRequest](https://developer.chrome.com/docs/extensions/reference/api/webRequest)
code can alter a sent header without changing the internal initiator.
Non-browser HTTP clients also control their headers. CORS alone cannot
authenticate a caller.

The
[browse 0.4.0 manifest](https://github.com/anomalyco/browse/blob/v0.4.0/public/manifest.json)
granted debugger and webRequest capabilities. Its
[public API](https://github.com/anomalyco/browse/blob/v0.4.0/rust/crates/browse-script/src/prelude.js#L610-L616)
did not support routing or general header replacement. The design excluded the
[internal debug channel](https://github.com/anomalyco/browse/blob/v0.4.0/src/background/agent-relay/commands.ts#L200-L202)
from generated code. Omitting Native Messaging depended on trusting the fixed
image, extensions and relay and limiting callers to the public API. Adding
privileged extensions requires a fresh threat review.

A proposed
[intercept](https://developers.cloudflare.com/containers/configuration/outbound-traffic/)
would verify server-assigned container ID, active status, unpredictable launch
generation, owner and allowed connection. Initial key registration would happen
in trusted startup before AI control. Retries would bind to the same recipient.
Signed challenges could establish continuity until an update discarded the key.
A key and nonce both supplied through an untrusted path do not establish
identity. A compromised launcher could substitute the initial key. Independent
enrollment, owner approval or an independently scoped release would be needed to
resist that case. These were protocol proposals. The review did not measure the
actual Origin on the managed image, other extensions' privileges or key
delivery.

## December 15 · Retrieval services compared

### Bitwarden Agent Access and Cloud Fill

The
[Agent Access preview](https://github.com/bitwarden/agent-access/blob/512756278c41d19314b462ca978c40d29c51bd36/README.md)
at 5127562 separated a
[relay](https://github.com/bitwarden/agent-access/blob/512756278c41d19314b462ca978c40d29c51bd36/crates/ap-relay/src/server/relay_server.rs#L18-L37)
holding connections and rendezvous codes in memory from a
[UserClient](https://github.com/bitwarden/agent-access/blob/512756278c41d19314b462ca978c40d29c51bd36/crates/ap-client/src/clients/user_client.rs#L244-L260)
handling identity, approval and retrieval. The extension would be a
RemoteClient. Both peers open WebSockets to the relay. Hosting only the relay
would leave the vault integration and answering peer missing.

The latest
[release](https://github.com/bitwarden/agent-access/releases/tag/v0.11.0) then
was 0.11.0 on March 21 UTC. The reviewed workspace was 0.12.0 and included a
newer JavaScript example. As of this review the last main-branch change removed
development documents on August 20. The last
[crates change](https://github.com/bitwarden/agent-access/commit/29db468af414fc27f361775952596c32e7a00187)
renamed proxy to relay on May 18. There was also an
[October prototype](https://github.com/bitwarden/agent-access/commit/c051972f840d4480c2ad6b39a8907f3bf8fe2891)
and a
[December 14 dependency migration](https://github.com/bitwarden/agent-access/pull/169).
Activity was insufficient to predict delivery dates or conclude that work had
stopped.
[Headless operation](https://github.com/bitwarden/agent-access/issues/163),
[startup configuration](https://github.com/bitwarden/agent-access/issues/149),
[custom fields](https://github.com/bitwarden/agent-access/issues/160) and remote
attestation (issue 130) remained open.

- [The listener](https://github.com/bitwarden/agent-access/blob/512756278c41d19314b462ca978c40d29c51bd36/crates/ap-cli/src/command/listen.rs#L42-L84)
  was interactive. Temporary in-memory approval caching by device and query did
  not provide persistent pairing or unattended authorization. The
  [Bitwarden provider](https://github.com/bitwarden/agent-access/blob/512756278c41d19314b462ca978c40d29c51bd36/crates/ap-cli/src/providers/bitwarden.rs#L152-L189)
  used an external CLI. Its search string could not enforce URI matching or
  policy. A custom
  [SDK listener](https://github.com/bitwarden/agent-access/blob/512756278c41d19314b462ca978c40d29c51bd36/examples/rust-listener/src/main.rs)
  could restrict automation to allowed targets. The example's blanket approval
  was unsuitable.
- [Protocol v0](https://github.com/bitwarden/agent-access/blob/512756278c41d19314b462ca978c40d29c51bd36/protocol-v0.md#5-application-messages)
  queried by domain, ID or search and returned a single item with fields. It
  lacked the candidate enumeration, precise field selection and passkey signing
  needed here. The CLI could return `login.totp` itself. A provider should
  supply the current code and keep seeds and unrelated notes out of the
  response. A reported origin was insufficient evidence of the destination. The
  initial restricted pilot contemplated one expressly selected item per site,
  rechecking the actual page and settings before fill. Multiple matches without
  a saved choice would stop. No pilot was run.
- [Pateat's field sources](https://github.com/risu729/pateat/blob/210f6d02b0bb616fa022246a13908800dcd382c4/apps/extension/src/login/vault.ts#L176-L185)
  were a possible insertion point.
  [URI matching and usernames](https://github.com/risu729/pateat/blob/210f6d02b0bb616fa022246a13908800dcd382c4/apps/extension/src/login/vault.ts#L63-L115),
  the catalog,
  [selection](https://github.com/risu729/pateat/blob/210f6d02b0bb616fa022246a13908800dcd382c4/docs/architecture.md#L836-L852),
  revocation, exclusions and
  [passkeys](https://github.com/risu729/pateat/blob/210f6d02b0bb616fa022246a13908800dcd382c4/apps/extension/src/passkeys/vault.ts)
  needed separate treatment. Values would be fetched for one login on demand,
  kept off disk and outside MCP responses. Failure could not silently switch
  vaults. The
  [JavaScript example](https://github.com/bitwarden/agent-access/blob/512756278c41d19314b462ca978c40d29c51bd36/examples/js-wasm/README.md)
  assumed window.localStorage and domain queries. An
  [extension service worker](https://developer.chrome.com/docs/extensions/develop/concepts/service-workers/lifecycle)
  would need temporary state, reconnection, ID queries and
  [CSP changes](https://github.com/risu729/pateat/blob/210f6d02b0bb616fa022246a13908800dcd382c4/apps/extension/wxt.config.ts#L72).
  Settings pairing, peer authentication and Bitwarden sign-in and unlock were
  separate.
- A self-hosted relay and independent Rust listener would still own durable
  sign-in and unlock state. A test connection with manual unlock could measure
  restart and approval frequency, using revocable, per-launch browser
  identities. The provider must enforce any intended restrictions. On
  Cloudflare,
  [outgoing WebSockets](https://developers.cloudflare.com/durable-objects/best-practices/websockets/)
  cannot hibernate. A Worker or DO relay would need incoming sockets,
  reconnection and replacements for the native interactive CLI and its child
  process. The
  [relay client](https://github.com/bitwarden/agent-access/blob/512756278c41d19314b462ca978c40d29c51bd36/crates/ap-client/src/relay.rs#L15-L39)
  and
  [WASM code](https://github.com/bitwarden/agent-access/blob/512756278c41d19314b462ca978c40d29c51bd36/crates/ap-client/src/clients/user_client.rs#L387-L396)
  were possible starting points. An on-demand Container or event-driven DO
  provider was considered. Neither port was required for the first release.

[Cloud Fill](https://github.com/bitwarden/clients/pull/24121) offered a related
MV3 prototype. A RemoteClient read the destination from the active tab,
rechecked it after approval and returned only the outcome. The
[WASM bindings](https://github.com/bitwarden/clients/pull/24126) and
[extension](https://github.com/bitwarden/clients/pull/24127) had separate
proposals. Its
[session storage](https://github.com/bitwarden/clients/blob/3bc35ec0194d79a2d9eb969cef8c20863199f9f4/apps/cloud-fill/README.md)
required pairing again after browser restart. Native Messaging initiated actions
and the relay delivered credentials. The
[source](https://github.com/bitwarden/clients/blob/c3d4e8c843fcb46488f596e162bc2c067e1831bd/apps/cloud-fill/src/relay-credential-source.ts)
requested a hostname and returned username and password with null TOTP. It was
unmerged and had not completed security review. A
[desktop experiment](https://github.com/bitwarden/clients/pull/25137) was also
separate from released headless support.

Other references included [Grok Bot Vault](https://docs.grok.com/grok-bot/vault)
and [Muse](https://www.meta.com/help/superintelligence/1047255454427887/) for
authorized operations without returning values to the model,
[KeePassXC](https://github.com/keepassxreboot/keepassxc-browser/blob/develop/keepassxc-protocol.md)
for local integration,
[agent-browser](https://github.com/vercel-labs/agent-browser/blob/main/skill-data/core/references/authentication.md)
for a stdio provider,
[OneCLI](https://github.com/onecli/onecli/blob/main/docs/vault-integration.md)
for Agent Access integration and
[1Password for Agents](https://support.1password.com/1password-for-agents-security/)
for delivering an item to an extension. Provider-side substitution and filling a
readable browser page have different exposure. These comparisons were
documentation and source reviews.

### CLI, SDK and Pateat reuse

One fallback proposed an isolated
[Vault Management API](https://bitwarden.com/help/vault-management-api/) process
and a small broker that mapped the caller to allowed destinations, items and
fields. Candidate metadata, single-use values and passkey signing would need
distinct operations. The broad API would stay private.

The [CLI](https://bitwarden.com/help/cli/) required a running process and local
state.
[POST /sync](https://github.com/bitwarden/clients/blob/8d65f48d32491644310c98b40177b95e15b78158/apps/cli/src/oss-serve-configurator.ts#L267-L295)
reached
[SyncCommand](https://github.com/bitwarden/clients/blob/8d65f48d32491644310c98b40177b95e15b78158/apps/cli/src/vault/sync.command.ts#L12-L27)
and
[fullSync](https://github.com/bitwarden/clients/blob/8d65f48d32491644310c98b40177b95e15b78158/libs/common/src/platform/sync/default-sync.service.ts#L126-L160),
normally checking the revision with an option to force a complete sync. An
external scheduler was needed for periodic work.
[Startup](https://github.com/bitwarden/clients/blob/8d65f48d32491644310c98b40177b95e15b78158/apps/cli/src/service-container/service-container.ts#L1273-L1287)
attempted automatic unlock. The
[secure storage key](https://github.com/bitwarden/clients/blob/8d65f48d32491644310c98b40177b95e15b78158/apps/cli/src/platform/services/node-env-secure-storage.service.ts#L78-L114)
in `BW_SESSION` also needed the corresponding local state. It could not
reconstruct a blank machine. Lock and logout required unlocking and signing in
again as appropriate. An API key alone could not unlock a vault.

The
[Password Manager SDK](https://github.com/bitwarden/sdk-internal/blob/651d24933174bd42552000e663ec29961b381a25/README.md)
is internal with no stable third-party API guarantee. The
[Secrets Manager SDK](https://github.com/bitwarden/sdk-sm) serves another
product. The Rust
[SyncClient](https://github.com/bitwarden/sdk-internal/blob/651d24933174bd42552000e663ec29961b381a25/crates/bitwarden-sync/src/sync_client.rs#L37-L119)
could perform sync and revision checks. The host must supply startup
authentication, scheduling, storage and revocation. The npm build included
`crypto_sync_handler.on_sync` with a different API surface from Rust.
[Openwarden](https://docs.rs/openwarden/latest/openwarden/) focused on personal
logins and had gaps for organization records, other item types and live server
validation.

[Pateat ADR 0005](https://github.com/risu729/pateat/blob/210f6d02b0bb616fa022246a13908800dcd382c4/docs/adr/0005-bitwarden-local-crypto.md)
selected the GPL SDK for key hierarchies, COSE, signatures, encrypted blobs,
legacy formats and organization keys.
[Local cryptography](https://github.com/risu729/pateat/blob/210f6d02b0bb616fa022246a13908800dcd382c4/packages/bitwarden/src/local-crypto.ts#L323-L380),
[transport](https://github.com/risu729/pateat/blob/210f6d02b0bb616fa022246a13908800dcd382c4/packages/bitwarden/src/transport.ts),
[account mapping](https://github.com/risu729/pateat/blob/210f6d02b0bb616fa022246a13908800dcd382c4/packages/bitwarden/src/account-map.ts),
validation, URI matching and TOTP were candidates for reuse.
[Refresh coordination](https://github.com/risu729/pateat/blob/210f6d02b0bb616fa022246a13908800dcd382c4/apps/extension/src/connections/sessions.ts)
needed a different storage adapter. Reusing this code removed the requirement
for a separate persistent CLI volume. The initial upstream was Bitwarden Cloud.
[Pateat already supported Vaultwarden](https://github.com/risu729/pateat/blob/210f6d02b0bb616fa022246a13908800dcd382c4/docs/adr/0059-latest-vaultwarden-server.md)
and
[its test target](https://github.com/risu729/pateat/blob/210f6d02b0bb616fa022246a13908800dcd382c4/tests/vaultwarden/compose.yaml)
was 1.37.5. The December 15 experiment switched
[environments](https://github.com/risu729/pateat/blob/210f6d02b0bb616fa022246a13908800dcd382c4/packages/bitwarden/src/environment.ts)
and mocked responses only. Migrating a real provider requires re-establishing
the endpoint, account, keys, authorization and item mappings.

### Which link sees plaintext

[Agent Access uses Noise](https://github.com/bitwarden/agent-access/blob/512756278c41d19314b462ca978c40d29c51bd36/protocol-v0.md#shape-of-the-solution)
to authenticate the peers and keep data private from a public relay terminating
separate WebSockets. Its
[relay model](https://github.com/bitwarden/agent-access/blob/512756278c41d19314b462ca978c40d29c51bd36/protocol-v0.md#relay-model)
also warns about weak pairing. A
[CONNECT tunnel](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.6) can
preserve a TLS session directly from Chrome to the provider. The tunnel had been
demonstrated separately. It was never an end-to-end Recludat login test. The
review found no basis for treating direct TLS as cryptographically inadequate.

For an HTTPS intercept or relay that terminates TLS, the initial design trusts
the intermediary. Exclude bodies, cookies and authentication headers from
general logs. A future untrusted relay would require additional authenticated
protection. [JWE](https://www.rfc-editor.org/rfc/rfc7516.html) supplies an
encrypted message format for request and reply.
[HPKE](https://www.rfc-editor.org/rfc/rfc9180.html) composes key encapsulation,
derivation and authenticated encryption. The proposal would evaluate JWE first,
authenticate the provider key independently of the relay, bind a verified
recipient key and correlate request, response, destination and expiry. Reject
replays and plaintext once protection becomes mandatory. Both ends would need
changes.

[Server-side token storage](https://www.rfc-editor.org/rfc/rfc10017.html#section-6.1),
[proof of possession](https://www.rfc-editor.org/rfc/rfc9449.html) and recipient
encryption do not establish the first extension identity or authorize an item.
The decrypting provider and receiving extension can still observe what they
process. Filled pages, the destination site, its TLS termination and the browser
host remain separate trust decisions.

## December 16 · Decisions after measuring both hosts

The initial packaging proposal put the SDK-backed provider, an independent
credential client and private Workers in a separate repository. It considered
public npm packages with distinct extension and Worker loaders. Some
[Pateat account types](https://github.com/risu729/pateat/blob/210f6d02b0bb616fa022246a13908800dcd382c4/packages/bitwarden/src/account-types.ts)
exposed SDK types. The proposal would keep public declarations independent, use
connection-bound handles and keep account state in Rust with limited returns to
JavaScript. Publication and the final shared package layout were separate
decisions.

Pinning the existing npm build was the first option. Rebuilding
[bitwarden-wasm-internal](https://github.com/bitwarden/sdk-internal/blob/f946b437c9c99f1f598d5a22d0596a704538ffc4/crates/bitwarden-wasm-internal/Cargo.toml)
from source could remove dependence on the published binary. A custom Rust
cdylib linking pinned core, crypto and vault crates could narrow the JavaScript
API. The
[vault crate](https://github.com/bitwarden/sdk-internal/blob/f946b437c9c99f1f598d5a22d0596a704538ffc4/crates/bitwarden-vault/Cargo.toml)
itself referenced core internals, HTTP, state and sync. Private fields and
generated exports made size savings uncertain before measurement. Direct Rust
linking still requires tracking internal API changes, excluding commercial-only
code and debugging features, and meeting
[upstream license](https://github.com/bitwarden/sdk-internal/blob/f946b437c9c99f1f598d5a22d0596a704538ffc4/LICENSE)
and
[distribution obligations](../../LICENSING.md).

The successful two-host trials changed the provider preference to Rust.
An intervening proposal kept the small credential client in TypeScript
until another language or application-layer encryption required Rust.
At 04:16 JST the decision was to use Rust and WASM for **both** clients.
Ordinary TypeScript or JavaScript Workers load the modules, without
`workers-rs`. Move provider request construction, response decoding,
validation and cryptography into Rust where practical. Thin host adapters
handle fetch, TLS, persistence and DO orchestration. Keep the remote
extension independent of the provider SDK and decryption key. Leave site
matching and filling with Pateat.

The launch model trusts a fixed image, known extensions and relay with
extension-initiated retrieval. The browser should be able to replace its
authentication mechanism later. The December 16 enrollment discussion
allowed two possible locations for key derivation. The subsequent decision
requires owner-browser processing. If that fails, stop and report why.
Do not route the master password through a server.

The earlier profile and transport proposals remain historical alternatives.
They do not permit giving the user's account key to the managed client.

## Additional source revisions

The December 14 review started with
[local decryption](https://github.com/risu729/pateat/blob/939facc85ce3ec1fcb0755f657dc3300a6f7d578/docs/adr/0005-bitwarden-local-crypto.md),
[offline unlock](https://github.com/risu729/pateat/blob/939facc85ce3ec1fcb0755f657dc3300a6f7d578/docs/adr/0075-vault-lock-and-timeout.md#L61)
and
[key retention](https://github.com/risu729/pateat/blob/939facc85ce3ec1fcb0755f657dc3300a6f7d578/docs/adr/0075-vault-lock-and-timeout.md#L27-L50)
at 939facc. The December 15 review checked
[Never mode](https://github.com/risu729/pateat/blob/66429eb9f5f3293c7ab01abaab9e32ca8d52f921/docs/adr/0075-vault-lock-and-timeout.md#L38-L65)
and the
[vault record cap](https://github.com/risu729/pateat/blob/66429eb9f5f3293c7ab01abaab9e32ca8d52f921/apps/extension/src/vault/record.ts#L13)
again at 66429eb. Pateat's
[passkey reprompt path](https://github.com/risu729/pateat/blob/210f6d02b0bb616fa022246a13908800dcd382c4/apps/extension/src/passkeys/runtime-shared.ts#L25-L70)
at 210f6d0 was a separate baseline.

For context, the reviews also consulted the
[Agent Access announcement](https://bitwarden.com/blog/introducing-agent-access-sdk/),
[protocol](https://github.com/bitwarden/agent-access/blob/main/protocol-v0.md),
[development history](https://github.com/bitwarden/agent-access/commits/main/)
and [SDK overview](https://github.com/bitwarden/sdk-internal#readme). These
links can change. The pinned revisions in the preceding sections identify the
code examined for those decisions.

Before a new compatibility run, inspect Pateat's
[local cryptography](https://github.com/risu729/pateat/blob/main/packages/bitwarden/src/local-crypto.ts),
[decryption behavior](https://github.com/risu729/pateat/blob/main/packages/bitwarden/src/local-crypto.ts#L248-L259),
[transport](https://github.com/risu729/pateat/blob/main/packages/bitwarden/src/transport.ts)
and
[assertion design](https://github.com/risu729/pateat/blob/main/docs/adr/0007-existing-passkey-assertions.md)
at the revision being compared. Use a fixed commit for the run. A moving branch
cannot identify a historical test input.

For the overall boundaries, see the full
[vault timeout policy](https://github.com/risu729/pateat/blob/939facc85ce3ec1fcb0755f657dc3300a6f7d578/docs/adr/0075-vault-lock-and-timeout.md)
and the
[Cloudflare binding model](https://developers.cloudflare.com/workers/runtime-apis/bindings/).
