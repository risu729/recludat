# Verification record

The [current design](../design.md) identifies the trusted components and the
parts still awaiting approval. All account data in these experiments were
synthetic. Tests of a client or local Worker do not establish production
readiness.

- [Browser and Worker experiments, December 14–17](2026-12-15.md) and
  [original synthetic data](pateat-worker-crypto.json)
- [Catalog and field measurements, December 20](catalog.md)
- [Private Cloudflare integration test, December 20](cloudflare.md)
- [Managed username comparisons, December 21](managed-comparison.md)

## January 2, 2027 · The history of the former Workers

The new Worker copies the saved history when the owner opens its page. The
[test](../../tests/former.test.mjs) runs this in the built Worker against a
stand-in with the same pages as the former one. It covers a failure at each
step, two open pages at once, rows that do not open, a note of another item,
history deleted during the copy and a former Worker that does not answer.
The real copy has not run yet.

## January 2, 2027 · One build for the Worker and the packages

The Worker had been bundled twice, by esbuild and again by Vite. Vite alone now
takes the sources, and a [plugin](../../workers/recludat/vite.config.ts) stops
the build at a source that may not be in the Worker. Its code shrank from 947 to
858 kB. Each push to main compiled the Rust code three times. The
[release workflow](../../.github/workflows/release.yml) compiles it twice, once
in CI with its cache and once without any for everything that is published.

npm
[looks at the calling workflow](https://docs.npmjs.com/trusted-publishers/) if
one workflow calls another. Therefore `release.yml` calls CI, and its name, the
push event and the provenance stay as they were. A release started by the end of
CI would have had another event, and its commit could be newer than the checked
one.

## January 2, 2027 · Aliases for Workers that sign in

Items release to an [alias](../design.md#logins-for-workers) instead of a Worker
ID, and each call names its page. The [login test](../../tests/login.test.mjs)
covers the mistakes that an item or the setting can have, and the
[caller test](../../tests/caller.test.mjs) asks for two pages through one
binding. An ID in an item, as the deployed Workers still expect it, is refused
by this code. The deployed items therefore need a second field before the
switch.

## January 2, 2027 · One Worker

The Worker for the tools and the owner page and the one with the account
[became one](../design.md#responsibilities). The
[full HTTPS test](../../tests/owner-connection.test.mjs) enrolls, reads, changes
and revokes through the one built Worker with a simulated provider. It now also
checks that no token of the provider reaches the page. The
[caller test](../../tests/caller.test.mjs) asks the Durable Object directly,
past the router and the entrypoints. Every method refused a missing proof, the
sign-in of the other Access application, a token of another Worker and one for
another audience, and wrote one line for each refusal. An account of 12 MB also
came through to the page. This code was not deployed. The first release still
has to show that `global_fetch_strictly_public` reaches the signing keys of
Access and a server in the own zone.

## January 2, 2027 · One Durable Object

Sync and Vault [became one](../design.md#responsibilities). The
[full HTTPS test](../../tests/owner-connection.test.mjs) enrolls, reads, changes
and revokes through the two built Workers with a simulated provider. Further
tests cover each
[step of the enrollment](../../tests/enrollment-steps.test.mjs), the
[connected account](../../tests/connected.test.mjs) after an interrupted or
refused refresh and the [migrations](../../tests/schema.test.mjs). The
[Vaultwarden tests](../../tests/vaultwarden.test.mjs) pass unchanged in what
they check. This code was not deployed. Entries below this one describe the
earlier split.

## January 2, 2027 · Smaller WASM modules

[The build](../../scripts/wasm.mjs) runs `wasm-opt -Oz` from Binaryen 133 on
both modules. Measured on Linux x64 with Node 26.15.1 and Rust 1.101.0:

| Module | Bytes before | Bytes after | `gzip -9` before | `gzip -9` after |
| --- | ---: | ---: | ---: | ---: |
| `bw_client_bg.wasm` | 3,237,966 | 2,999,435 (-7.4%) | 1,143,454 | 1,149,144 (+0.5%) |
| `credential_client_bg.wasm` | 202,802 | 185,587 (-8.5%) | 67,744 | 69,107 (+2.0%) |

The uncompressed size is what counts for a Worker, against a
[limit](https://developers.cloudflare.com/workers/platform/limits/#worker-size)
of 64 MiB. A compressed download gets no smaller. The Rust build already
optimizes for size over the whole program. `-Os` and `-O3` left the provider
1.9% and 2.0% larger than `-Oz`. Repeated runs in Node showed no clear
difference in the time to compile the provider. The start at Cloudflare was not
measured. Two runs on the same input gave the same bytes.

## December 26 · Logs without values

Workers Logs had been off in all three Workers. Before they were turned on,
Cloudflare's own lines for another Worker behind the same Portal were read. They
have the address, the headers and the names of the called methods, but no body
and no arguments. The Access token and the owner's email are hidden there.

The [test with the built Workers](../../tests/owner-connection.test.mjs) sends
all that they log to a local tail Worker and compares it with the texts that a
tool or another Worker got or returned, the credentials and the keys. It found
none of them. With the ID of an item written to a line on purpose, it
failed. Hidden headers were not part of it, because the local runtime has its
own rule for them.

## December 25 · Tokens that identify a Worker

Cloudflare's
[OIDC tokens](https://developers.cloudflare.com/workers/configuration/federated-credentials/oidc-tokens/)
name the Worker they were issued to. The feature is in beta and has no local
signer. The [local tests](../../tests/caller.test.mjs) use the built Workers
with a synthetic signer and key. They cannot show that Cloudflare's own tokens
arrive and verify in Recludat's three Workers, so the MCP Worker tried every
audience every 15 minutes.

The trial passed if every scheduled run succeeded, over at least one hour and
one further release. In the first release a receiver kept the signing keys for
ten minutes, so each run also fetched them. A missing run counted as a failure.

It passed on December 25. All six runs from 06:30 to 07:45 UTC succeeded, the
last one after a further release. The three Workers had no failed request in
that time. The private entrypoints therefore require the token from the next
release on.

After that release the five runs from 08:15 to 09:15 UTC succeeded too. A later
release removes the schedule.

## December 24 · MCP 2026-07-28 only

The MCP Worker also answered 2025-11-25 and earlier. We looked for a caller that
needs this.

- The Cloudflare MCP Portal is the only client that the owner has registered. It
  [probes each upstream](https://developers.cloudflare.com/cloudflare-one/access-controls/ai-controls/mcp-portals/#transport)
  for 2026-07-28 and falls back to the 2025 handshake only without it. It
  chooses the version toward its own clients separately, so an older client can
  still use Recludat through it.
- Recludat records no requests. The request logs of three other Workers behind
  the same Portal show what it sends. In the seven days to December 24 they hold
  10,636 requests from the Portal. All named 2026-07-28, and none lacked the
  version header, as an older `initialize` would.
- No script or health check calls `/mcp`. Clients that connect directly, such as
  those in the owner's
  [client trials](https://github.com/risu729/handbook/blob/main/research/mcp/compatibility.md),
  do not use Recludat. One that speaks only an older version has to go through
  the Portal.

The Worker now answers an older request with HTTP 400 and a JSON-RPC error
before it reads the vault. An older notification gets an empty 202 and is
dropped. The [MCP tests](../../tests/mcp.test.mjs) cover
the refusal, and discovery, tool listing and calls with the version pinned.
A call through the Portal has to be repeated after the release.

## December 24 · Audience of Bitwarden cloud tokens

Enrollment with a Bitwarden cloud account always failed after a correct
password and second factor. The relay and Sync required `api` in the access
token's `aud` claim, and our synthetic tokens had it. Bitwarden's tokens do
not.

- Bitwarden's server
  [registers the API resource](https://github.com/bitwarden/server/blob/416c90ae0a4025ac4ce9b209c9d78beabebfe60c/src/Identity/IdentityServer/ApiResources.cs#L14)
  without scopes. Duende IdentityServer
  [adds an audience](https://github.com/DuendeSoftware/products/blob/b40bb6102ae599399b0afee518d85373fd158a03/identity-server/src/IdentityServer/Services/Default/DefaultTokenService.cs#L191-L201)
  only for a resource that a requested scope selects.
- The API itself
  [does not check the audience](https://github.com/bitwarden/server/blob/416c90ae0a4025ac4ce9b209c9d78beabebfe60c/src/SharedWeb/Utilities/ServiceCollectionExtensions.cs#L479).
- The
  [sample token of the official clients](https://github.com/bitwarden/clients/blob/ea437a3f39b3677fc1cf3f5fec6b974b867cb09e/libs/common/src/auth/services/token.service.spec.ts#L67-L92)
  has `"scope": ["api", "offline_access"]` and no `aud`.

Both now require `api` in `scope`. They still refuse a token whose `aud` names
something else. The issuer, client, device, subject and email checks are
unchanged. The synthetic tokens have the claims of the sample. This rests on the
published sources. No real token was read, and no real account has been enrolled
with the change yet.

## December 24 · Vaultwarden 1.38.0 and V2 accounts

We moved the [isolated Vaultwarden checks](../../tests/vaultwarden.test.mjs)
from 1.37.5 to 1.38.0. All of them first failed at registration. Two things
had to change.

- The server
  [refuses fewer PBKDF2 iterations](https://github.com/dani-garcia/vaultwarden/blob/d9c15a57f626348db121e48341e2a4c6b56b5547/src/api/core/accounts.rs#L1103)
  than its default for a new account, so the synthetic accounts use 600,000.
- An item saved without its password history now answers `null` where 1.37.5
  answered an empty list. The history check expects `null`.

We also added a V2 account. Enrollment and the first Sync refresh run for
both kinds. The SDK's own registration made the keys of the V2 account.
Password sign-in to one needs
[client version](https://github.com/dani-garcia/vaultwarden/blob/d9c15a57f626348db121e48341e2a4c6b56b5547/src/api/identity.rs#L613-L670)
2026.10.1 or later. The MCP reads and the item edits still use a V1 account.

The same day the owner page gained a Vaultwarden server. The
[browser test](../../tests/owner-connection.test.mjs) now also connects a V1 and
a V2 account to the isolated 1.38.0 container through the three packaged
Workers. Chromium submits the owner page over loopback HTTPS. Sync passes on
sign-in and every read, Vault decrypts, and MCP finds the item and returns its
current code. Until the browser host's entrypoint was removed on December 25,
the test also read the server's origin and a catalog through it. An edit on the
server retires the old snapshot. MCP then adds a field, creates a login and
moves it to the trash on both accounts. Access is simulated, the container has
no second factor, and no request left the machine. It shows nothing about
reaching a real server from Cloudflare's network.

## December 21 JST · npm migration

Production builds now load [the local provider](../../packages/provider).
Only the comparison suite exports the pinned Pateat tree. The provider's
tests moved with its sources. Pateat keeps the destination-authorization
checks that depend on the extension's settings.

- Linux, Node 26.15.1 and the pinned SDK passed 1,545 provider cases. The
  extension interface, wire protocol, local Vaultwarden and Worker tests
  ran on synthetic data. The old results below describe their original
  revisions.
- [Package tests](../../tests/packages.test.mjs) pack and extract the
  actual archives. An isolated consumer type-checks their public entry
  points without the SDK. Both WASM modules initialize, a mismatched
  response is rejected and managed imports exclude provider runtime code.
  The separate browser SDK entry bundles its local asset.
- [Release tests](../../tests/release.test.mjs) use local fixtures for
  bootstrap and recovery. The [publication checks](../npm-release.md)
  still require the registry's actual signatures and provenance. Local
  packing cannot demonstrate a successful OIDC publication.

## December 21 JST · Registered managed reads

The [registered read tests](../../tests/registered.test.mjs) use the
[synthetic provider](../../tests/registered.mjs), two independent in-memory
SQLite databases with the production row protection, both WASM modules and
the pinned Pateat adapter on Linux with Node 26.15.1. A test host supplies
the session identity and retains the catalog in memory. The managed
operations have no deployed binding.

| Operation on 129 synthetic logins | Provider syncs | Ciphers opened by Vault | Metadata pages |
| --- | ---: | ---: | ---: |
| Load a changed account | 1 | 129 in one open | 3 |
| Check an unchanged revision | 1 | 0 | 0 |
| Load again after losing the in-memory catalog | 1 | 129 in one open | 3 |
| Use the last password or request a current code | 1 per call | 1 per call | 0 |

Pages started at offsets 0, 64 and 128. The separate checks against the
two registered stores do not fetch from the provider. The
[earlier measurements](catalog.md) used the isolated comparison authority.
These counts cannot establish deployed latency or peak memory.

An ordinary login and a passkey without a login URI both worked through
Pateat. Changes before use retired both selections. Other controls cover
an empty catalog, a last-page edit, unsupported items, a snapshot ID reused
for different contents, confirmation failure, lost connectivity, revoked
stores, interrupted delivery, stale codes and UTF-8 limits. A valid
encrypted login with a name too large to transfer originally left its
predecessor usable on restoration. The test now requires the old snapshot
to retire before encoding. A separate race exposed a lost intermediate
update when a second read restored the original bytes during verification.
Tests now interleave another read at SDK open, confirmation and publication.
They also drop a response, reject SDK admission, refresh an unchanged
session and exercise the versioned and older private responses. The owner
test then also checked that Pateat's binding could not read an active
registered account. Production no longer has that entrypoint.

## December 20 · Implementation comparison

Run [the pinned build](../../README.md#build-and-test) from a clean checkout.
Tested locally on Linux with Node 26.15.1, Rust 1.99.0, wasm-bindgen 0.2.130,
the [Pateat pin](../../scripts/reference.mjs) and
[SDK revision f946b43](https://github.com/bitwarden/sdk-internal/tree/f946b437c9c99f1f598d5a22d0596a704538ffc4).
The JS reference uses 0.2.0-main.1293. The client and provider WASM outputs
in this run were 200,005 and 2,416,852 bytes respectively. These are module
sizes for the tested feature set. They exclude JS, peak memory and the cost
of inspecting a production vault.

| Suite | Passed | What it checked |
| --- | ---: | --- |
| [Local reference](../../tests/reference.test.mjs) | 20 | Pateat session creation, fixed inputs and expected values, matcher without a separate regex runner |
| [Provider](../../tests/provider.test.mjs) | 22 | Same 20 fixtures, strict reopening with the saved key, metadata checks, invalid input and seed handling |
| [Managed client](../../tests/managed.test.mjs) | 21 | Same 20 cases with the extension adapter, another check for navigation, replay, invalidation and revocation |
| [WebAuthn](../../tests/passkey.test.mjs) | 2 | Local and remote assertions, independently verified signatures and negative controls |
| [Wire protocol](../../tests/protocol.test.mjs) | 3 | Empty catalog, 129 items over three pages, malformed or changed pages, cancellation and bounded errors |
| [Built Workers](https://github.com/risu729/recludat/blob/ffec19d78ee66af8745e0c1f2b6ff041c5ef88d7/tests/workers.test.mjs) | 5 | Private service bindings, four failure scenarios and a 129-item encrypted catalog in the Workers runtime |
| [Page selection](../../tests/pagination.test.mjs) | 3 | Whole-generation verification, page and field selection, revocation, duplicates and byte limits |
| [Vaultwarden](../../tests/vaultwarden.test.mjs) | 1 | Isolated registration, login, encrypted create and update, sync, revision and stale selection |
| [MV3 extension](../../tests/browser.test.mjs) | 1 | Packaged client WASM, the Pateat adapter, an isolated regex Worker, one-use choice and revocation after reload |
| [Owner browser](../../tests/enrollment.test.mjs) | 7 | Local unlock, dedicated Worker, channel checks, empty and populated snapshots, replay and failure checks |
| [Native Rust client](../../crates/credential-client/src/lib.rs) | 2 | Correlation and permitted field identifiers |

The first ten rows total 85 Node tests. The last row runs under Cargo. The
[fixture matrix](../../tests/fixtures.mjs) covers legacy, modern, v2 and
organization records, custom fields, multiple login items in one connection,
passkeys, TOTP, URI modes, equivalent domains, archived and deleted records,
changed and reordered data and re-prompted items.

The first provider comparison passed **19 of 22** cases. The unresolved
cases were **uri-passkey**, **passkey** and **reprompt**. The first two
compared a display projection with
separately decrypted passkey credentials. The comparison now uses the dedicated
credential path and checks the RP, origin, challenge, user handle, credential
ID, authenticator data and signatures. ECDSA signature bytes need not coincide.
The third case had rejected all re-prompted items. The managed path now follows
the approved policy while the local path remains unchanged.

When integrating the extension we also found that the standalone URI parser
missed regex matches. The live matcher runs its regex phase before deciding
whether there is a unique candidate. Tests use an injected runner for fixed
patterns. A separate Chromium extension test packages the client and loads
Pateat's isolated regex Worker. A synthetic transport connects the extension
page to the Vault test authority. The page can select and use a field once.
After reloading, it selects again and refuses to release that field if the
connection is then revoked. It has no host permissions. This does not test
website autofill, a signed extension or caller identity. Importing the provider
barrel in an early browser build retained transport initializers. An explicit
list of metadata functions and an input graph check now keep the provider SDK
and transport out of the managed bundle.

An alternate host matches only with an equivalent-domain
group. Changed and reordered custom fields are fixtures. Transfer of prior field
approvals is outside this comparison.

The Vaultwarden image was pinned by digest at version 1.37.5. An initial
creation returned HTTP 422 until the request included `encryptedFor` for the new
account. The test now checks a login in an initially empty sync, compares
username, password and TOTP at a fixed test time, changes one synthetic
encrypted field, checks a new revision and rejects the previous snapshot. This
uses a fixture update through the server API. General write authorization and
conflict recovery remain unimplemented.

Miniflare loads the actual outputs with compatibility date 2026-12-17.
Sync can publish only to the intake. HTTP requests receive an empty 404.
Missing control bindings, revocation followed by restoration, failure to
confirm a result, source failure and an interruption immediately before the
authority publishes all prevent new use. The last test also verifies that
direct replay fails until a fresh sync authorizes the fixture again. The
authority and source are test doubles. The additional 129-item run publishes
a full snapshot and exercises three pages, a field on the last page and
revocation through the same bindings. See the separate
[catalog measurements and raw samples](catalog.md).

The owner test uses a separate Chromium context. All requests are fulfilled
in memory. The pinned SDK opens PBKDF2 and Argon2id fixtures in a dedicated
Worker. A synthetic receiver compares every submitted field, including the
user key, with the expected local material. A fresh provider opens the
snapshot after the browser closes. This includes legacy, modern v1, v2,
organization and empty vault cases. Changing user, connection, server,
version, email or digest fails. The test also rejects an unsupported KDF,
a wrong password, a security downgrade and expiry during unlock.

An early error-path run recorded four SDK error messages. Even the lowest
verbosity can log. The dedicated Worker now disables SDK console output and
fetch, runs with a policy blocking network connections and terminates after
one attempt. The harness checks console and page events, unexpected requests,
cookies and browser storage. It contains no form, user session or real
credentials. It does not establish memory erasure, browser crash safety,
production identity, durable replay protection or secure transport.

## December 21 JST · Hosted owner and read-only MCP builds

The combined local CI run passed 150 Node tests and two native Rust tests
with no skips. That count includes the
earlier comparison suite. The standalone client WASM was 200,005 bytes.
The provider WASM was 2,465,098 bytes. The owner page loads a separate
8,712,803-byte WASM module from the pinned npm SDK. Cloudflare dry runs
validated all three build outputs. They did not install an account, enable
a hostname, inspect production logging or establish live memory limits.

- [Browser and Worker round trip](../../tests/owner-connection.test.mjs).
  A loopback HTTPS listener with an ephemeral test certificate exercised
  Chrome's origin and Fetch Metadata headers. A synthetic issuer signed
  separate owner and MCP grants. The unmodified three Worker builds served
  the owner page, handled an Argon2id and two-step login, sealed each
  operation and activated separate encrypted SQLite records. A real MCP
  SDK client called all three tools. Both objects were evicted and reopened
  before use and after revocation. Ordinary changes propagated on the next
  read. An old handle failed after an item was removed and restored.
  Unavailable or corrupt responses and replayed setup attempts failed.
- [Transport tests](../../tests/enrollment-provider-relay.test.mjs) used
  controlled cloud responses. An ordinary cross-origin browser cannot assume
  access to the identity service. The relay uses the real Chrome web client
  type. The [provider protocol](../../enrollment/provider-protocol.mjs) supports
  the tested V2 baseline in the
  [server constants](https://github.com/bitwarden/server/blob/416c90ae0a4025ac4ce9b209c9d78beabebfe60c/src/Core/KeyManagement/Constants.cs#L5-L6).
  The [Vaultwarden tests](../../tests/vaultwarden.test.mjs) used an isolated
  instance of 1.37.5 with no host port. They exercised genuine provider
  registration, login, encrypted updates, sync and browser origin checks.
  Neither suite used an operational account.
- [Sync](https://github.com/risu729/recludat/blob/ffec19d78ee66af8745e0c1f2b6ff041c5ef88d7/tests/sync-session.test.mjs)
  checked durable reservation, one-use material, rotation, failure between
  writes, interrupted reads, late revocation, ordinary changes and an enrollment
  interrupted by an edit.
  [Ordering](../../tests/enrollment-provider-order.test.mjs) checked that the
  same admitted bytes define both the digest and page order. A change entirely
  inside an already unsupported item need not change its marker. The count
  describes only the received envelope.
- [Management](../../tests/management.test.mjs) and
  [MCP](../../tests/mcp.test.mjs) checked strict field projection, linked
  values, explicit current codes, unsupported markers, URL credentials,
  pagination, invalid schemas and service binding selection.
- [Response protection](https://github.com/risu729/recludat/blob/2bda4524494b1a9cade2c018b754330e78ff2a4c/tests/response-packet.test.mjs)
  exercised 2, 4 and 16 MiB synthetic messages between local workerd and Chrome.
  In a separate one-process measurement, encryption at 16 MiB increased peak
  process RSS by about 121 MiB over a warmed empty response. This includes
  synthetic input generation and measures neither isolate memory nor a full
  upstream exchange. Treat 16 MiB as a wire limit. Test small inputs first and
  measure realistic peak usage at the edge.

## December 21 JST · Vaultwarden edits through both MCP revisions

The [browser test](../../tests/owner-connection.test.mjs) ran twice on
Linux with Node 26.15.1. The SDK's default connection negotiated
`2025-11-25`. A second connection required `2026-07-28` with no fallback.
Each run checked 28 calls to `search_items`, `get_item` and `list_folders`
after enrollment. Each call caused one provider sync, including requests
that failed because the snapshot had changed. The count excludes setup,
tool discovery and revocation. Since December 24 the test runs once, with
[2026-07-28 only](#december-24--mcp-2026-07-28-only).

- **Local execution** used Chromium over loopback HTTPS, Miniflare with
  the three production build outputs and two SQLite Durable Objects.
  The [fixture](../../tests/vaultwarden-mcp.mjs) edited synthetic records
  directly in an isolated [Vaultwarden container](../../tests/vaultwarden.mjs)
  running 1.37.5. Each sync took the encrypted ciphers and folders from
  that server. MCP only issued reads.
- **Simulated services** supplied the Access grants, hosted provider login,
  second factor, session, profile and HTTP responses. The test served
  the encrypted records through a synthetic EU account using the same
  fixture key. It did not test a direct Vaultwarden option in the owner
  page, deployed Access, a hosted account, Portal or ChatGPT discovery.

The next read observed edits to the name, username, notes, favorite flag
and visible custom field without another login. Moving the item left
its revision unchanged and invalidated the previous snapshot. Archive,
trash and restore changed which searches returned the item. Only an
explicit request on an eligible login returned a current numeric code.
The integration case checks its shape. The
[management test](../../tests/management.test.mjs) compares the value,
period and validity boundary with the local provider at a fixed time.

An owner grant failed at the MCP endpoint and an MCP grant failed on
the enrollment page, assets and API. Protected markers in passwords,
history, hidden fields, card numbers, security codes and SSH records
stayed out of tool results. The unsupported SSH record prevented a claim
of completeness. The client could see the secure note, cardholder and
expiry, document numbers and public passkey labels. Sensitive values
placed in visible fields can still be returned.

Since 2026-12-24 the card record holds an ordinary synthetic number instead
of a marker. The test expects its first six and last four digits in the
results and rejects the middle ones.

Follow the [build and test instructions](../../README.md#build-and-test) with a
local Docker daemon. Initial setup may need network access to fetch packages,
the pinned Pateat reference and the Docker image. The Vaultwarden container
itself runs without a network. After `mise run test` builds the bundles, rerun
only the integration case from the repository root.

```sh
mise exec -- node --test --test-concurrency=1 \
  --test-name-pattern='MCP observes edits in isolated Vaultwarden' \
  .build/owner-connection.test.mjs
```

## Conditions for real enrollment

- Verify the live Access owner, the two distinct audiences and all path
  boundaries, protected assets, anonymous rejection, Portal authorization
  and client discovery with synthetic data. Verify that no sensitive
  values are recorded by any enabled logging or tracing path.
- Verify restart, key rotation, organization changes, interrupted
  publication and revocation with the deployed storage. Keep restoration
  offline. Both records together lack independent protection against a
  coordinated rollback under the same keys. Follow the
  [recovery procedure](../management.md#deployment-and-recovery).
- Measure the cost of a complete account in each deployment. The
  [comparison path](catalog.md) at 10,000 items with 64-item pages requires
  315 client requests for two complete listings and one field. These are
  internal requests. The [registered path](../../workers/vault/managed.mjs)
  can reuse an unchanged catalog after a fresh provider check. Measure
  transfer, per-page confirmations, revocation and timeout behavior on the
  actual managed transport. A 16 MiB snapshot cannot fit in one
  [SQLite Durable Object row](https://developers.cloudflare.com/durable-objects/platform/limits/#sql-storage-limits)
  under the 8 MB limit reviewed in December. Recheck storage, CPU, request and
  memory limits before selecting a deployment tier. The
  [planning limits recorded in December](https://github.com/risu729/recludat/blob/8b42c4415949c956a44bedced03027ed4284a72c/docs/research/recludat-authority.md?plain=1#L157-L166)
  distinguish the Pateat HTTP response limit from the independent local
  record limit, even though both were 16 MiB.
- Authenticate the managed transport and verify the actual sender, tabs,
  frames, multiple connections and the packaged extension. Inspect logs,
  exceptions, traces, browser snapshots and restart state for disclosure.
- Test attachment integrity and history preservation independently. Exercise
  cancellation through a real transport and conflicts across clients.
- Review the upstream SDK pin and the
  [narrow maintenance advisory](../../deny.toml) for chrono. Check for a
  maintained compatible release on each update. Keep enrollment and all
  real-account tests subject to separate approval.
- Check every caller's named entrypoints. Neither Sync nor the public
  router may request arbitrary decryption. Both MCP clients must lack
  Pateat's catalog binding. Verify the private Workers have no public
  routes and that none of the three has a preview or development URL.
- Test missing state, partial sync, concurrent refreshes, delayed responses,
  manual locks, logout, expiry, revocation and image or extension updates.
  Never release stale data after a failed sync.
- On synthetic sites, compare local and managed candidates, field use,
  current TOTP, signed assertions and actual autofill on the same encrypted
  records. Include prior field approvals, exclusions, linked fields, default
  choices and unsupported formats. Reject missing, repeated and mixed-generation
  pages. Preserve the distinction between no match and an unavailable result.

## Conditions for management operations

The [management design](../design.md#recludat-mcp-and-changes) keeps reads
and changes on separate bindings. Verify deployed responses, search and
errors for unintended disclosure. Each change needs a separate schema,
preservation of unknown fields and reconciliation after ambiguous results.

### Changes through the packaged Workers

On December 24 the [packaged Workers](../../tests/vaultwarden-changes.mjs)
changed isolated Vaultwarden 1.37.5 and then 1.38.0 through all eight tools,
with a V1 account. A field was appended to a login, a note, a card, an identity
and a login with a passkey. The server's records were identical apart from that
field. Archiving, the trash and moving left the rest of each record unchanged. A
creation whose answer was replaced by an error was found again and not repeated.
On 1.38.0 the same test later marked an item as a favorite, renamed its folder
and created a secure note. The item kept its folder, and the earlier folder name
was listed. The folder could be deleted only after both items had been moved
out, one of them from the trash, and their records stayed the same.

The [change tests](../../tests/changes.test.mjs) use both production stores,
Sync, Vault and the WASM module with a simulated provider that fails on any
other route. They cover rejection, lost requests and answers, repeated and stale
calls, revocation during a change, an edit by another client just before, during
and after a change whose answer was lost, unknown properties, organization
items, the password policy, files with and without their own key and an account
with sealed items. A sealed test item has a property that no released client
knows. The test opens the item and finds one added field and no other
difference.

The [tests of the change records](../../tests/receipts.test.mjs) use the same
simulated provider. They cover a lost answer, a proven and an unproven result,
an open record after a revocation, paging, expiry, deletion while a change is
settled and the absence of names and values in the stored rows. The test with
isolated Vaultwarden also reads the records of its changes through the packaged
Workers.

- On December 24 a client changed one synthetic login and one folder on hosted
  Bitwarden through the MCP Portal. `create_login`, `add_field`,
  `create_folder`, `move_item`, `archive_item`, `unarchive_item`, `trash_item`,
  `restore_item`, `edit_item_uris`, `restore_item_uris` and
  `restore_item_values` returned `done`, and later reads showed the change and
  no other. `move_item` left the item's revision date as it was.
- On December 25 `set_item_values` on the same login filled the empty
  authenticator key, refused to replace the username without `overwrite`, and
  then replaced the username, the password with a generated one, and a custom
  field. `restore_item_values` put all four back, and the history listed each
  step.
- On the same day `set_favorite` and `rename_folder` changed the login and its
  folder and changed them back. The login stayed in the folder, and the history
  listed the earlier folder names. `create_note` saved a note.
- `delete_folder` refused as `folder-not-empty` while the login was in the
  folder and in the trash. After the login had been moved out, it deleted the
  folder. The login was unchanged except for its folder, and all other folders
  were still listed.
- A change was refused as `stale-snapshot` after another client had changed
  another item in between. With a new snapshot it was `done`.
- Also on December 25 `create_item` saved a card, an identity and an SSH key
  with a generated Ed25519 key. Reads returned the first six and last four
  digits of the card number, and only the length and kinds of characters of the
  full number, the security code and the private key. `add_field` added a hidden
  field, which was read back the same way.
- `create_item` refused a bank account as `type-not-offered`, and no such item
  was found afterwards. The server reported version 2026.11.4 with
  `pm-32009-new-item-types` off. The refusal returned no snapshot and retired
  the one it was given, so the next change needed a new read.
- A driver's license and a passport have not been tried there, and neither has
  any bank account, license or passport on a server that offers them. Their
  routes and rules come from the
  [reviewed server source](https://github.com/bitwarden/server/blob/1115778cd68190375a909d700483ba70c0d7e9bd/src/Api/Vault/Controllers/CiphersController.cs).
  Try each one on synthetic items there before relying on it.
- The sealed item format has only been tested with the simulated provider.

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

### Vaultwarden personal item updates

On December 21 JST we exercised 1.37.5 with SQLite and one synthetic
personal account in an offline container. The
[repeatable checks](../../tests/vaultwarden.test.mjs) read back persisted
state through a fresh sync. They cover two failure modes.

- Replacing a password and a Hidden field with one explicit history entry
  left exactly that entry. Omitting history on a subsequent notes edit
  cleared it. A client may construct history itself. This test measures
  server storage only.
- Moving and archiving advanced the account revision but left the item
  revision unchanged. A notes edit from the original copy passed the
  revision check and undid both changes. Moving a valid ID followed by an
  unknown ID returned 400 after moving the first item. Trashing and
  restoring that archived item preserved its folder and archive date.
  The separate [browser test](../../tests/owner-connection.test.mjs)
  simulates an archive with an unchanged item revision. The first pinned
  read fails, active and archived searches reflect the change, and
  restoring the prior bytes does not revive the old snapshot.

Additional one-off probes with the same pinned server found that identical
creates made duplicate items and folders. A partial update without a folder
cleared the assignment. Repeating archive or trash changed its timestamp.
A full replacement preserved seven supplied history entries in order, and
omitting them cleared all seven. An append preserved the earlier fields
when the client supplied the complete current record.

For a separate concurrency probe, two logical clients shared a session
and started with the same item. One edited notes. After confirming
that edit by sync, the other submitted a
name change from the old copy with its old revision. The differences below
are between the server revisions of the base and first edit. We timed the
first edit relative to creation. Waiting after the edit would not change
this difference.

| Difference in server revisions | Stale full update | Result on sync |
| --- | --- | --- |
| 129 ms and 1,388 ms | 200 | The earlier notes edit was lost |
| 2,489 ms | 400 | The earlier notes edit survived |
| Missing or malformed revision | 200 | The newer state could be overwritten |

The
[server check](https://github.com/dani-garcia/vaultwarden/blob/6ed6921cc2b0e03b4d74189574d2a5e71c512e97/src/api/core/ciphers.rs#L454-L467)
rejects a difference of more than one **whole** second. The timed probes are
observations outside CI. A fresh read narrows the race without closing it,
including for an append implemented as full replacement. These tests do not
establish hosted Bitwarden behavior, retention or client-side history rules.

## History

The
[complete migration snapshot](https://github.com/risu729/recludat/tree/8b42c4415949c956a44bedced03027ed4284a72c/docs/research)
preserves the earlier design alternatives and their sources. Use the
[current design](../design.md) for implementation decisions.
