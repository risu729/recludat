# Verification record

The [current design](../design.md) identifies the trusted components and the
parts still awaiting approval. All account data in these experiments were
synthetic. Tests of a client or local Worker do not establish production
readiness.

- [Browser and Worker experiments, December 14–17](2026-12-15.md) and
  [original synthetic data](pateat-worker-crypto.json)
- [Catalog and field measurements, December 20](catalog.md)
- [Private Cloudflare integration test, December 20](cloudflare.md)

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
| [Built Workers](../../tests/workers.test.mjs) | 5 | Private service bindings, four failure scenarios and a 129-item encrypted catalog in the Workers runtime |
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

The Vaultwarden image is pinned by digest at version 1.37.5. An initial creation
returned HTTP 422 until the request included `encryptedFor` for the new account.
The test now checks a login in an initially empty sync, compares username,
password and TOTP at a fixed test time, changes one synthetic encrypted field,
checks a new revision and rejects the previous snapshot. This uses a fixture
update through the server API. General write authorization and conflict recovery
remain unimplemented.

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

## Conditions for real enrollment

- Verify the same browser-only unlock with an authenticated owner session,
  a complete provider exchange and protected storage. Include Argon2id and
  supported legacy accounts, rejection of unsupported formats, server and
  account substitution, empty vaults and single use across restarts.
- Test protected durable restart, successful key rotation against Pateat,
  organization changes, rollback and independent revocation, including a
  real interruption before atomic publication. Measure realistic vault
  sizes, concurrency, storage, peak memory and latency.
- Measure the cost of admitting and hashing the full envelope on every request.
  At 10,000 items with full 64-item pages, two complete listings and a field
  require 315 requests. Vault opens a page or one selected item after validating
  the published generation. Evaluate reuse per authorized generation alongside
  revocation and timeout tests. A 16 MiB snapshot cannot fit in one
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
- Check every caller's named entrypoints. Neither Sync nor a public router
  may request arbitrary decryption. Public pages, routers and both MCP
  clients must lack Pateat's catalog binding. Verify that no public or
  preview URL can invoke the Workers.
- Test missing state, partial sync, concurrent refreshes, delayed responses,
  manual locks, logout, expiry, revocation and image or extension updates.
  Never release stale data after a failed sync.
- On synthetic sites, compare local and managed candidates, field use,
  current TOTP, signed assertions and actual autofill on the same encrypted
  records. Include prior field approvals, exclusions, linked fields, default
  choices and unsupported formats. Reject missing, repeated and mixed-generation
  pages. Preserve the distinction between no match and an unavailable result.

## Conditions for management operations

Before enabling management reads, test responses, search and errors for
unintended disclosure. The
[management design](../design.md#recludat-mcp-and-changes) keeps saved password
disclosure undecided. A write handler needs separate entrypoints, schema and
authorization, preservation of unknown fields and reconciliation after ambiguous
results.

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

## History

The
[complete migration snapshot](https://github.com/risu729/recludat/tree/8b42c4415949c956a44bedced03027ed4284a72c/docs/research)
preserves the earlier design alternatives and their sources. Use the
[current design](../design.md) for implementation decisions.
