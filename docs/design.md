# Recludat design

A managed browser needs to sign in without receiving the owner's Bitwarden
master password. Recludat offers five read tools, seventeen tools that each make
one typed change and a separate [owner registration page](management.md).
Register only in a trusted browser outside AI control. A browser MCP operates
the managed browser. It receives no vault RPC or enrollment UI. Only the private
Worker that hosts the browser does. See the [verification
record](research/README.md) for tests and remaining limits.

## Responsibilities

| Component | Authority | Constraints |
| --- | --- | --- |
| Owner enrollment page | Open the existing user symmetric key (USK) inside the owner's browser | Separate authenticated session outside AI control, recording and browser snapshots |
| Vault, the Durable Object | Provider authentication and refresh, a fixed list of changes, decryption of one account, answers to authorized requests | Checks every caller itself. Returns no key, provider token, seed or full record. Only the owner page gets the encrypted account, once during enrollment |
| Pateat in a managed browser | Enumerate the entire connected catalog and use selected logins, cards and identities | Enforce browser, account, item, site and field choices in the trusted extension |
| Recludat MCP | Search, get visible item data and enumerate folders | Owner Access application, explicit disclosure rules and a closed list of changes |
| Browser MCP | Browser operations | Cannot choose a vault role, proxy arbitrary RPC or fetch the catalog |

One Worker, `recludat`, holds all of this. Its [router](../workers/http.mjs)
serves only the authenticated `/mcp` and `/enroll` surfaces. Never publish a
development or preview subdomain. Everything that lasts is in one Durable Object
of the class `Vault`. Until 2027-01-02 there were three Workers. Sync held the
provider session and Vault the user key, each under a key of its own, and a
third one served the tools and the page. All three were changed by the same
deployment, so the split protected little. It needed two revisions that had to
agree, tokens between the Workers and a second round trip for each read. The
owner approved [the plan](https://github.com/risu729/recludat/issues/159) that
joins them.

The object can be reached by other code than the router, for example by another
Worker with a binding to it. It therefore authenticates every caller itself,
before it touches the account, and each public method takes the proof for that.
What the router or an entrypoint has checked counts for nothing there. An
argument, browser profile, user-provided connection ID or URL cannot select a
permission.

| Methods | Proof |
| --- | --- |
| `read`, `change` | The owner's sign-in to the Access application of the tools |
| `owner` | The owner's sign-in to the Access application of the owner page |
| `browser` | The token of the Worker in `LUSTRET_WORKER_ID`, for the audience `recludat/browser-v1` |
| `login`, `assertion` | The token of a Worker in `LOGIN_WORKERS`, for the audience `recludat/worker-login-v1` |

Access signs the owner in at the edge and adds a token to each request. The
[check](../workers/access.mjs) of that token verifies the signature, issuer,
owner, audience and expiry. The router makes it before it parses anything, and
the object makes it again. A token for one of the two applications opens nothing
of the other.

Another Worker is identified by a
[token from Cloudflare](https://developers.cloudflare.com/workers/configuration/federated-credentials/oidc-tokens/),
which is valid for five minutes. The object [checks](../workers/caller.mjs) the
signature, the issuer, the exact audience and the ID of the Worker. It accepts
only a deployed Worker. The properties of a
[service binding](https://developers.cloudflare.com/workers/runtime-apis/bindings/service-bindings/)
prove nothing, so Recludat does not read them. Before the token was required, a
[trial](research/README.md#december-25--tokens-that-identify-a-worker) tested it
on the deployed Workers.

Without a valid proof there is no answer, also while the signing keys of Access
or Cloudflare cannot be read. The owner page is then unavailable too, and the
owner can end the session at the provider instead. Recludat keeps the keys in
memory for some time to bridge a short failure.

Lustret's browsers run near Japan. The object therefore has the
[location hint](https://developers.cloudflare.com/durable-objects/reference/data-location/#provide-a-location-hint)
`apac-ne`, which is no guarantee. The hint counts only when an object is first
used. A move takes an object with a new name, which begins empty. The owner
first revokes the connection, because the old object would otherwise keep its
key, and enrolls again after the release.

The database has [numbered migrations](../workers/schema.mjs). A released one is
never edited. An older release refuses a database of a newer one.

Callers get the same answer to every failure. The reason goes only to the
[logs](logs.md), which hold no value of the vault.

Two kinds of bindings come from outside this repository.
[Lustret](#managed-pateat) opens `Browser`, and the Workers that [sign in by
themselves](#logins-for-workers) open `WorkerLogin`. Both send the token with
their call.

Rust and WebAssembly do not hide secrets from their hosts. Trust includes the
enrollment page and its publisher, the managed transport, Pateat, Vault and
the principals that can change their code or bindings. A standard
provider sync token may also authorize upstream writes. Using the
[provider's API scope](https://github.com/bitwarden/server/blob/1115778cd68190375a909d700483ba70c0d7e9bd/src/Api/Startup.cs#L111-L116)
only for sync does not make it read-only.

The [first release](management.md#deployment-and-recovery) creates the key on a
GitHub-hosted runner. No check, build or later release gets it. They use only
the names of the bindings.

A site can observe filled values. A browser operator may also reuse a session.
Keeping the master password out of AI tools depends on never enrolling in the
managed browser or storing that password in an ordinary login. These limits
apply even though no MCP tool returns a saved password.

## Enrollment and freshness

One installation has one connected account. The enrollment flow in
[registration.mjs](../enrollment/registration.mjs) is separate from Pateat. The
[lower-level unlock test](../tests/enrollment.test.mjs) retains the standalone
owner comparison. The [full HTTPS test](../tests/owner-connection.test.mjs)
exercises the built Worker, browser and encrypted durable state with a simulated
provider.

1. Issue a fresh four-minute challenge for the server that the owner selects: a
   region of Bitwarden's cloud or the exact HTTPS origin of a
   [Vaultwarden server](management.md#a-vaultwarden-server). The ticket holds
   that server, and nothing changes it later. Each request names the attempt and
   its step. The object gives no step twice and reserves each one durably before
   a provider request.
2. Derive the verifier and open the user symmetric key in a disposable Worker in
   the owner's browser. The approved hosted flow relays the verifier and any
   one-time codes through Vault during sign-in. Neither is stored. The plaintext
   password never enters a server request. A password verifier can authorize a
   login. This is an explicit trust in Vault. Vault keeps the provider's tokens
   to itself, in the protected record of the attempt. The browser gets the
   account as the provider encrypted it, without the tokens, and sends back the
   user key, the signed security version and a digest of what it has verified.
   The digest must be one that Vault has computed from its own answer. Reject
   changed content during activation even when the change would be allowed
   later. These messages have no encryption of their own besides HTTPS. Until
   2027-01-02 they did, because another Worker stood between the page and Vault.
3. One SQLite Durable Object holds the account as one protected record: the
   session, the user key, the digest of the last content and the snapshot ID.
   [WebCrypto](../workers/protection.mjs) seals it with A256GCM and a random IV,
   for exactly this place, generation and state. Every step replaces it with one
   conditional write, so a delayed step loses against a later one. The last step
   reads the account from the provider with the new session, verifies every item
   with the SDK, and only then connects it. If anything fails there, it clears
   the attempt. An unfinished attempt expires after four minutes. The database
   keeps no full snapshot. It does keep the encrypted
   [earlier states](#replacing-values) of items that Recludat changed.
4. Ordinary edits flow into reads automatically.
   [One module](../workers/vault/account.mjs) asks the provider for the account.
   It obtains the complete account directly over HTTPS on each read, which only
   managed browsers [use again for 5 seconds](#one-provider-read-for-5-seconds).
   It removes the single-use refresh token from the record before it sends it,
   and commits the replacement before proceeding. A lost refresh can require new
   enrollment. It accepts no ciphertext or digest from a caller. Canonicalize
   unordered sets before hashing and paging. Retain display order in fields,
   URIs and other ordered data. Each changed digest gets a new, random snapshot
   ID in the same write, and so does the next state after a malformed or
   incomplete answer or after a change that was sent. This distinguishes A → B →
   A even if B could not be opened. Token rotation alone keeps the ID. A
   temporary outage blocks release until a successful fresh check, except during
   those 5 seconds.
5. Vault checks the original identity, account key material, KDF, security
   version and organization keys. A differing account or key state stops
   use and drops the keys. For an ordinary change Vault verifies every supported
   cipher before it publishes the new snapshot ID. Reject malformed
   items and unknown key ownership. Unknown item types contribute only to
   a coverage count. So does an SSH key, bank account, driver's license or
   passport that is malformed or cannot be opened, because one of them must
   not block the account.
   The managed Pateat path requires complete admission. Its catalog leaves
   these four types out, because Pateat fills nothing from them.
6. For management, open at most 2,000 supported items for one search, or a
   selected record. A [managed scan](#managed-pateat) can prepare all metadata
   pages together. Check before returning that the enrollment and the snapshot
   still hold. Never serve a previous snapshot when a provider read fails. Vault
   retains no decrypted items across reads. The provider supplies no independent
   signed proof of freshness.

### Revocation and exposure

A revocation clears the record and gives it a new generation, also when it is
empty. What still runs then gets no answer. Kept item versions and
[change records](#change-records) outlive a revocation. The owner page has one
separate button to delete both. A delayed request cannot restore an older
generation. An Access logout, MCP disconnect, provider session termination and
sign-out from a website affect different sessions. The database does not protect
against a restore of an old generation together with its key. Follow the
[recovery procedure](management.md#deployment-and-recovery) before a restore.
Terminate affected managed sessions separately.

After an ordinary website logout
[Pateat can log in again](https://github.com/risu729/pateat/blob/210f6d02b0bb616fa022246a13908800dcd382c4/docs/adr/0062-log-in-again-after-a-logout.md?plain=1#L183-L233)
according to policy. It must respect a pause, manual lock or disabled
connection.

| Hypothetical exposure | Consequence and response |
| --- | --- |
| Recludat's Worker, or a credential that can deploy it | Assume exposure of the whole vault and of the provider session. A changed Worker could also tamper with the next registration page. Disable access, revoke sessions and verify code and configuration before reconnecting. |
| Worker in `LOGIN_WORKERS` | It could use what the items release to it, and act in the accounts that it signs in to. Remove its alias from those items and from the list, end its sessions at the sites and look for passkeys added there, and replace the released passwords. |
| Lustret's Worker, or a credential that can deploy it | It could read the whole catalog and every password, current TOTP code and passkey assertion in it, every card with its number and security code, and the phone number and custom fields of every identity. Vault cannot tell an invented launch from a real one. Unset `LUSTRET_WORKER_ID`, release, replace every login in the vault and have the cards reissued. |
| Site cookie, Chrome or site TLS termination | Revoke affected site sessions and assess any values visible while filling. |
| Provider token | Revoke the provider connection. Review the upstream actions authorized by the token. |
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
protected account and freshness checks as management. A
[host module](../workers/vault/host.mjs) turns them into the calls below. The
`Browser` entrypoint gives them to one Worker, the host of the managed browsers
in [Lustret](https://github.com/risu729/lustret). The setting
`LUSTRET_WORKER_ID` names it, and without the setting nobody gets an answer.
Neither MCP may supply a session or obtain a catalog.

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

### One provider read for 5 seconds

A login asks for the account ten times or more, one after another, and each
provider read took 0.7 to 1.9 seconds on December 30
([pateat#2593](https://github.com/risu729/pateat/issues/2593)). On 2026-12-31
the owner accepted that a managed browser notices a change up to 5 seconds late.
Vault therefore uses a provider read again for all requests of managed browsers,
for 5 seconds from its start. It keeps the ciphertext and the user key in memory
for that time, and no opened item.

Before each reuse Vault confirms that the read is still its current state, and
once more before anything is released, as after a provider read. So only what
happens outside Recludat can go unnoticed for that time: an edit in a
Bitwarden client, a session that was ended at the provider, or an outage of the
provider. These end the reuse at once:

- a change made through Recludat
- a later read, such as one of a tool, that found another state
- a revocation of the enrollment

Vault then reads from the provider, and the request fails if that read does. The
tools, changes and [logins for Workers](#logins-for-workers) always read from
the provider.

### Turns

Two provider reads at once could spend the same refresh token. A
[gate](../workers/vault/gate.mjs) therefore gives each provider read and each
change a turn of its own. Requests that arrive before a read starts share it,
because its answer is newer than all of them. Each one still checks its own
session and revision. If the read fails, all that share it fail, and the next
request reads again. What opens the state of a finished read runs side by side.
The next read or change waits for it, so that no answer fails only because the
account moved on meanwhile. `page` and `finish` need no turn. They take
their pages from memory and only check that the state still holds. With a turn
for each request, five browsers needed more than the 15 seconds for the eight
requests of a scan, and every scan that failed started again
([pateat#2552](https://github.com/risu729/pateat/issues/2552)).

Up to eight scans can be open at once, each launch can have four unanswered
requests and the account 32. The
requests of a scan follow each other: one that overlaps another of the same scan
ends it. A scan's 15 seconds include the time its pages wait
for a turn. `end` neither cancels a request nor blocks one that waits or comes
later. The host must check the launch before it calls Vault and again before it
releases the reply.

A refused or failed call answers `null` without a reason. `end` answers
nothing. A new enrollment needs a new launch.

- A cold or changed scan needs one provider read, admits the complete account
  and opens every cipher together. Close the provider before delivering
  metadata. Pages use the existing wire with up to 1,000 items, 1 MiB of
  serialized item data and 2 MiB per reply. Confirm the state before
  each release and after the consumer finishes. A failed, incomplete or
  replayed scan yields no reusable revision. Retire an old selection even
  when the new catalog cannot fit the transfer limits.
- Only the trusted extension may reuse a complete admitted catalog, in memory
  for the current session. Check all active connections before the next choice,
  including a default, a sole candidate or no match. A provider read, at most 5
  seconds old, must confirm the same enrollment, snapshot and complete input
  digest before Vault can avoid reopening and resending a catalog. The
  comparison value grants no authority. Keep the extension's own metadata check.
  Any disagreement under the same generation is an error. Change the comparison
  version or invalidate held catalogs when the projection changes without a
  corresponding change to provider data.
- Request fields, current codes and assertions separately, except for the
  grouped usernames below. Read the account
  again, refuse a changed selection and confirm before releasing a result.
  Discard a code that has left its time window. Re-select after a change.
- The owner decided on 2026-12-26 that a managed browser also gets cards and
  identities. A field request can name the six fields of a card, the phone
  number of an identity and the custom fields of both. Pateat fills nothing
  else of an identity, so Vault refuses its other fields, such as the name,
  address or social security number. Secure notes release nothing. The catalog
  names which of these own fields of a card or an identity hold a value, as
  `filled`, but never a value itself.
- Pateat compares the usernames of up to 32 candidates for a page. The owner
  asked on 2026-12-23 to make this faster while keeping every check. A group of
  username requests reads the account twice, once before and once after. The
  second time usually
  [confirms the first read](#one-provider-read-for-5-seconds). Both must find
  the same enrollment, snapshot and complete input digest, or no username is
  released. Vault opens only the selected ciphers together. Each request keeps
  its own ID and is validated as before. The group accepts no other field, code
  or assertion.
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

Managed Pateat may also ask for a `conditional` request, as of a passkey
autofill, and for the RP ID of another site that lists the page as a
[related origin](https://w3c.github.io/webauthn/#sctn-related-origins). Pateat
decides which login answers a conditional request. It reads the other site's
list and names the RP ID in `relatedRpId`. Vault refuses such an RP ID without
that name. It does not read the list itself. Vault already relies on Pateat for
the page's origin, so a false name gives nothing that a false origin would not.
The Workers below get neither kind.

## Logins for Workers

Some of the owner's other Workers sign in to the owner's accounts without a
person. Most of them collect account data for Kogane, one Worker for each
service. The owner decided on 2026-12-25 that they may use saved logins and
passkeys, and that each item alone says which Worker gets what. On 2026-12-28
and 2027-01-02 the owner let a Worker outside Kogane use the same entrypoint,
for a username and a one-time code and then for a password, and accepted that a
mistake in an item's field could release more to it.

The owner releases an item with a text field called `recludat`:

| Part after the alias | What the Worker gets |
| --- | --- |
| `+username` | The username |
| `+password` | The password |
| `+totp` | The current one-time code, never its seed |
| `+passkey` | Signatures of the saved passkey, never its key |
| `+PIN` | The text or hidden field called `PIN` |
| `+card=main` | The text `main`, as if it were a field called `card` |

`vpass+username+password` releases a usual login to the Worker with the alias
`vpass`, and `vpass+passkey` is enough to sign in with a passkey alone. A comma
separates several Workers, and each gets only its own part.

The form with `=` gives a Worker something that the service does not know, for
example a name to tell several accounts apart, without another field. Everyone
who can read the item can read it, so it is no place for a secret. The text ends
at the next `+` or `,`. Spaces around it do not count. A real field of the same
name is not read. An empty text, a repeated name, or a text for one of the parts
above, such as `+password=x`, is a mistake.

Nothing else leaves the item, and an alias with nothing after it is a mistake. A
field called `username`, `password`, `totp`, `passkey` or `recludat` cannot be
released, nor one with `+`, `,`, `=` or a space at either end in its name. If
the owner has several accounts at one service, each of their items carries the
alias.

The token names the ID of the [calling Worker](../workers/caller.mjs). The
setting [`LOGIN_WORKERS`](../workers/login-workers.mjs) lists the Workers that
may ask at all, as `vpass=<Worker ID>,chat=<Worker ID>`. The text `none` lists
nobody. It turns the verified ID into the alias for the items. A Worker that is
deleted and created again has a new ID, and then only the setting changes. An
alias has at most 32 lowercase letters, digits and hyphens and begins with a
letter. It cannot be one of the five names above or look like an ID. Do not use
the name of a released field either: with a Worker called `pin`, a comma instead
of `+` in `vpass+username,pin+password` gives it the password. A release with a
wrong or repeated entry stops. The setting is a secret, because the list tells
which services the owner uses. Until 2027-01-02 the items had the IDs
themselves, and nobody could read from an item which Worker it meant.

Two places outside the calling Worker must therefore allow it, the setting and
the item. The setting stays because the change tools can also write the field.
It does not stop them from releasing more to a Worker that is already listed.

Each call names the sign-in page as `{ url }`, as `new URL(url).href` writes it.
The caller chooses it freely, so it is no permission. It cannot reach an item
that is not released to the caller. One binding is enough for a Worker with
several pages.

[Vault chooses the items](../workers/vault/login.mjs). It opens only the logins
of the personal vault and leaves out archived and deleted ones. The answer is a
plain value. It names no other item and no other Worker.

- `login(token, { url })` gives `logins`, one for every item that matches the
  page and releases more than a passkey. Each has `username`, `password` and
  `totp` only if released, and always `fields`, an object of the released
  fields. `totp` has the code as `value` and its end as `validUntilMs`. It can
  be over when the answer arrives, so the Worker checks that and asks again. The
  Worker signs in to each account. It can tell them apart by `username`, if
  every item releases it. An address without a match rule of its own usually
  matches by domain. If a service gives each account a host of its own, every
  page then gets the logins of all these hosts. A text such as `+site=one` names
  the right one. With the rule "Host" on its addresses, an item matches only its
  own host.
- `assertion(token, { url }, options)` signs what the site asks for and gives
  `assertion` with `credentialId`, `clientDataJSON`, `authenticatorData`,
  `signature` and `userHandle`. The options are `challenge`, `rpId`,
  `allowCredentials`, `userVerification` and `timeout`, with bytes as base64url.
  A `transports` list may stay. The Worker leaves out everything else, because a
  conditional or immediate request and unknown members are refused. The origin
  comes from `url`, so a page on another origin gets nothing. Vault signs only
  if exactly one released passkey fits. With an empty `allowCredentials` that
  must be a discoverable one.

| Status | Meaning |
| --- | --- |
| `ok` | The answer has `logins` or `assertion`. |
| `none` | No item matches the page and releases a login, or for `assertion` a passkey, to this Worker. |
| `missing` | An item lacks what it releases. `field` names it. |
| `unsupported` | The match cannot be decided, a value cannot be used, several passkeys fit, or the `recludat` field of an item is wrong. |
| `refused` | The token, the Worker, the address or the options are wrong, or no released passkey fits the options. |
| `disconnected` | Only a new enrollment by the owner helps. |
| `unavailable` | Try again later. |

- An assertion tells the site that the owner was present and verified, although
  no person took part. Vault cannot see what the Worker does after it signed in,
  or whether the site asks for a sign-in or for approval of something else. Some
  sites ask for no further check after a passkey. The owner accepted that on
  2026-12-25.
- Vault runs no regular expressions and guesses no missing setting. A released
  item that matches only through such a URI gives `unsupported`.
- A released field must occur once. One that looks like a seed for one-time
  codes is `unsupported`. So is an item with several passkeys, or one whose
  passkey counts its uses.
- A mistake in the `recludat` field of an item that surely matches the page
  reaches only the Workers that it can concern. One in the entry of another
  Worker, such as `chat+card=`, is ignored. One in the entry of the calling
  Worker, or in any wrong entry with its alias as a word, makes the whole answer
  `unsupported`. So does text that is no entry of its own after the caller's
  entry, such as `password` in `vpass+username,password`, because it may belong
  to the release. In `chat+card=main vpass+password` the comma before a listed
  alias is missing, which is a mistake for both Workers. Any other mistake that
  does not tell which Worker it means, such as `vpas+password`, stops the answer
  only if that would be `none`. It then does not look like a missing item. An
  entry with an alias that is not listed yet, or no longer, counts the same. It
  never stops the entries beside it. A field that is hidden or occurs twice is a
  mistake as a whole, and concerns a Worker if its alias is in it.
- An empty `recludat` field releases nothing and is no mistake, so clearing it
  takes a release back. If an item only may match the page, its mistakes are
  ignored, because they would stop every page. A correct entry for the caller
  still counts there as a released item.
- One released item that is `unsupported`, or `missing` something that the call
  would use, stops the whole answer, also if the site names the passkey of
  another item.

All values come from one provider read, which Vault confirms again before any
answer. A call waits its turn like every other read of the account. An item with
a master password prompt is returned as for managed Pateat, if it is released.

Reasons are an exception among the private entrypoints, which otherwise answer
every failure alike. A collector runs without a person, and has to know whether
it may try again. Vault therefore marks an enrollment whose refresh has failed,
and one whose refresh did not end within 45 seconds counts as lost as well.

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

Of the provider's dependencies, the Worker uses `valibot` and `tldts`. `otpauth`
and `cbor2` belong to the local vault in the browser, and the build fails if the
Worker contains one of them. `type-fest` has only types. The published
declarations need it, because they use the same tagged types as the SDK.

Managed consumers import only the metadata, WebAuthn and field-evidence
helpers they need. The extension owns destination authorization, settings,
account choice and browser interaction. Vault still checks each request and
assembles the signed result. No provider SDK belongs in the modules for the
session, MCP or the managed client.

[The pinned Pateat revision](../scripts/reference.mjs) is a compatibility
oracle. Only the test and measurement bundles resolve its imports. A release
build has no dependency on Pateat. The [release process](npm-release.md)
publishes both packages at one semantic version through GitHub OIDC.

## Recludat MCP and changes

The [management contract](management.md#tool-contract) implements five read
tools and seventeen changes. The [tools](../workers/mcp) own the policy. Reads
and changes are separate methods of Vault, and `read` cannot change anything. No
client can read passwords, hidden values, earlier ones of either, TOTP seeds,
full card numbers, security codes or private keys. It sees that they exist, with
their [length and kinds of characters](management.md#hidden-values). Cards show
only the [first six and last four digits](management.md#card-numbers). Notes,
URL queries, identity documents and other ordinary values can contain sensitive
data. Never search a secret as a yes/no oracle.

The owner chose on 2026-12-24 to describe them. Before, a hidden field left no
trace in a result, so a client could not tell a missing field from a hidden one
and learned only from a refused change that a name was in use. The WASM module
computes the description, so these values never leave it. It also withholds a
field that is a URL with credentials. An item read returns the item together
with the newest kept versions from one fetch of the account, so both belong to
the same snapshot.

Vault runs the search, not the tool. One request reads the account once.
The WASM module opens one item at a time, reduces it to what an item read shows,
and passes only that to the [search](../crates/recludat-core/src/search.rs).
Only matching items and the values that matched leave the module. The tool and
Vault check the request against the [same schema](../workers/filter.mjs). For a
change, the tool builds its arguments from the [parts](../workers/requests.mjs)
of the request that Vault then checks.

Memory, not CPU time, is the reason for the limit of 2,000 items. In a local
test in Node on 2027-01-02, without network time, each synthetic item had
about 2,300 bytes of stored data:

| Items | CPU time without a match | Memory of the WASM module |
| --- | --- | --- |
| 2,000 | 0.4 seconds | 55 MB |
| 4,000 | 0.8 seconds | 108 MB |

A Worker has 128 MB, which also hold the account as text. The module parses all
items of a call before it opens the first. Raise the limit only after it reads
them one after another.

### Changes to personal items

Each change is its own MCP tool, so that a client can ask about or disable each
one. There is no generic update and no bulk operation. Only `set_item_values`,
`create_item` and a hidden field of `add_field` take a secret. Changes apply to
personal items only.

| Change | Provider request | Refused when |
| --- | --- | --- |
| Create a login with a generated password | `POST /ciphers` | The folder does not exist |
| Append a text, Boolean or hidden field | `PUT /ciphers/{id}` | The name is in use by any field, including a hidden or linked one, a visible value is one that reads would hide, such as an authenticator seed, the field is a `recludat` field that [could not release anything](#logins-for-workers), or the update would lose data |
| Create a secure note | `POST /ciphers` | The folder does not exist |
| Create a card, an identity, an SSH key, a bank account, a driver's license or a passport | `POST /ciphers` | The folder does not exist, a date, PIN or account type has a form that Bitwarden's apps cannot show or edit, the SDK cannot read the SSH key, or the server has not turned the type on |
| Create a folder | `POST /folders` | The exact name exists |
| Rename a folder | `PUT /folders/{id}` with the name | The folder does not exist, or another folder has the exact name |
| Delete an empty folder | `DELETE /folders/{id}` | The folder does not exist, any item is in it, or another folder is nested below it by name |
| Set or clear the favorite mark | `PUT /ciphers/{id}/partial` with the mark and the current folder | The item is in the trash |
| Move one item to a folder or out of its folder | `PUT /ciphers/move` with one ID | The folder does not exist |
| Archive, unarchive | `PUT /ciphers/{id}/archive` or `/unarchive` | The item is in the trash |
| Move to the trash, restore | `PUT /ciphers/{id}/delete` or `/restore` | |
| Set or clear values, restore values from a version | `PUT /ciphers/{id}` | See [replacing values](#replacing-values) |
| Add and remove URIs, restore the URIs of a version | `PUT /ciphers/{id}` | A URI to remove is not visible in the item |

1. **Authorize.** The tool passes on the owner's sign-in. A request names
   one operation, its typed values and the snapshot of the client's last read or
   change. A different current snapshot stops it, and the refusal does not
   return the current one. The client has to read again. One call can therefore
   change only a state that the client has read or that its own last change
   produced, and only once. Recludat has no approval page. The owner decided on
   2026-12-24 to have none for overwriting values. The changes here follow the
   same rule because each one can be undone, except that a
   [deleted folder](#favorites-folders-and-new-items) comes back only as a new
   empty one. By 2026-12-25 the owner had approved every change tool, including
   `create_item` for all kinds of items, for regular use through the MCP Portal.
   A further change tool needs its own approval there. Tool annotations let a
   client ask first. Recludat does not know whether it did.
2. **Prepare.** [Vault](../workers/vault/changes.mjs) reads the account again
   and checks the item in its latest state. The
   [WASM module](../crates/recludat-core/src/secret.rs) generates the password
   from the characters of Bitwarden's own generator and encrypts. It opens a new
   login or a sealed item again and proves that it is the intended one. The
   password leaves it only as ciphertext. An appended field is encrypted alone
   under the item's key. All other ciphertext of that item stays byte for byte
   the same. An item in the sealed format has one ciphertext for everything.
   Vault adds the field to the decrypted content as it is, including properties
   that the SDK does not know, and encrypts that content again. The SDK must
   then read the same item with one more field. Text that the hosted provider
   would reject as too long after encryption is refused.
3. **Record.** Before it sends, Vault writes the intent to its
   [journal](../workers/vault/journal.mjs), protected like the account row. An
   entry holds IDs, fingerprints and the result, and no value or name. Results
   stay for 24 hours, up to the newest 200. An open entry stays until it is
   settled. Revoking the account clears them.
4. **Send.** Vault sends a change only for the exact state that it has just
   read. The [provider module](../enrollment/provider-sync.mjs) has a closed
   list of routes. Permanent deletion of items, bulk changes and vault purge are
   not on it. For an existing item it fetches that item once more, compares its
   whole content and stops if it differs. It also refuses a full update if the
   provider's record has a property that the update would drop. It sends once. A
   provider token could do more than these routes, so this limit rests on that
   module.
5. **Reconcile.** A fresh sync decides the result, whatever the provider
   answered. A new item is recognized by its own ciphertext. Another client's
   edit encrypts it anew and erases that trace. A lost change therefore counts
   as not applied only if the item is untouched, or if no item or folder was
   added or removed. The result carries the new snapshot only if nothing else in
   the account changed since the client's read.

| Status | Meaning |
| --- | --- |
| `done` | The fresh read shows the change and nothing else changed in the item. |
| `unchanged` | The item already was in that state. Nothing was sent. |
| `refused` | This call sent nothing. The reason comes from a fixed list. |
| `not-applied` | The change did not happen. The provider rejected it, or everything it could have changed was untouched after 60 seconds. |
| `conflict` | Another edit came in between, or an accepted change is missing. The change may or may not be there. Read before trying again. |
| `unknown` | No fresh read could settle it yet. Another change of the same item or folder is refused as `change-pending`. So is creating or renaming any folder while another folder's new name is open. After 60 seconds the next change call or the alarm settles it. |

Repeating a call with the same arguments, including the old snapshot, reports
the recorded result and never sends again while the journal has it. A result
without a snapshot means that the client must read before another change. The
same arguments with a new snapshot are a new request.

The provider has no atomic conditional update. Between Vault's last comparison
and the write, another client's edit can still be lost when a field is appended,
a value is replaced or a folder is renamed. The kept version is from before that
edit. Setting a favorite can undo another client's move in the same way.
The [provider's limits](research/README.md#limits-imposed-by-the-provider) allow
no complete protection. The other changes touch one property only.

### Replacing values

The owner decided on 2026-12-24 that any value may be overwritten without
an approval page, on the condition that the earlier state is kept. Filling an
empty value, such as a missing authenticator key, is not an overwrite.
`set_item_values` refuses with `not-empty` if any chosen value exists, unless
the call sets `overwrite`. Bitwarden's master password prompt does not limit
these tools.

- **Earlier states.** Before it sends the update, Vault fetches the item once
  more and compares it with the one that it read. It then
  [stores that encrypted item](../workers/vault/versions.mjs) for one year, with
  the operation and the written fields. If this fails, nothing is sent. The
  item stays encrypted with the account key inside the protection of the row.
  Vault removes a version again only if the provider
  rejected the change or a fresh read still shows the old item. An item that
  another client changed or deleted meanwhile is a `conflict`, and the version
  stays.
- **Everything else.** Only the written values get new ciphertext. In the sealed
  format Vault edits the decrypted content in place, including what the SDK
  does not know, and the SDK must then read exactly the intended item.
- **Bitwarden's own history.** The provider stores the history that a client
  sends. Vault therefore adds a replaced login password or named hidden value in
  the format of the official clients, newest first, with at most five entries.
  Writing the same value again also adds an entry, unlike in the official
  clients, because the item read shows the dates. So five such writes push out
  all older entries. Older entries keep their exact ciphertext. The official
  clients record nothing for other values. The kept versions cover those.
- **Every item type.** The owner decided on 2026-12-24 that Recludat has to
  handle all of Bitwarden's item types, and that hiding a value must not hide
  that it exists. For an SSH key a client sets only the private key. Vault reads
  it with the SDK's importer, as the official clients do, and writes or restores
  it together with the public key and fingerprint that the importer returns.
  The importer also reads ECDSA keys, which the official clients refuse to
  import for now.
  A key with a passphrase is refused, because the official clients store keys
  without one. In the newer item types the SDK leaves out a value or date that
  it cannot read. Vault neither writes there nor restores such a value, because
  it only looks empty.
- **Hidden values stay hidden.** No operation changes the name or type of
  a custom field or copies one value into another place. Restoring puts
  a value back only into the field that it came from, and refuses if that
  field has become hidden or visible since. An authenticator seed in a
  visible text field is refused.
- A text for the field `recludat` that does not have
  [the form there](#logins-for-workers) is refused, also when it is restored. So
  is a new field of this name that is hidden or a checkbox. Otherwise a mistake
  would show only when a Worker signs in. The Worker need not be listed yet, and
  clearing the field takes the release back. A hidden field of this name that
  exists already releases nothing and takes any text.
- **No comparison.** Writing a secret always encrypts and sends it, even if it
  is the same as before. The result and the listing never say whether it was
  equal. Otherwise a client could test guesses. The
  [length and kinds of characters](management.md#hidden-values) rule out some
  guesses, which matters for a short value such as a PIN. Showing them is the
  owner's choice.
- **Listing.** `list_item_history` names what each change wrote. It shows an old
  value only if the item read shows that field both in the old state and now. A
  password, authenticator key, card number, security code or hidden value is
  only described. A custom field whose name occurs more than once is only named.
  A client can restore both without seeing them. Bitwarden's own history is part
  of the item read. A page ends early rather than exceed the response limit.
- **URIs.** They decide where a client offers a password. Their own tools allow
  a separate prompt in the MCP client. A kept URI retains its match rule.
  Clients leave out a URI with a missing or wrong checksum. It keeps its place
  and text.

A client that passes a password or authenticator key has already seen it. The
[operating rules](management.md#changes) cover where such an argument can be
logged. Generated passwords never leave Vault in clear. A passkey cannot be
added this way. The site waits for the browser to create the key, so that
needs a browser extension. Reading hidden values is not planned for now.

A login is saved before its website registration. The site then receives the
password from the saved item through [managed Pateat](#managed-pateat), like
any other login. This replaces the earlier plan to fill first and to keep the
pending password in Vault. A lost page or a failed registration leaves a login
in the vault, which the owner can use or move to the trash. It cannot leave
a site account with a lost password. Filling a new-password field waits for
the managed browser. Until then the owner uses an ordinary Bitwarden client.

### Favorites, folders and new items

The owner approved the first three changes on 2026-12-24, also for the MCP
Portal, and asked for the others on the same day.

- **Favorite.** The provider's only small request for it sets the favorite and
  the folder together. Vault sends the folder that it has just read. It
  compares the item again and refuses if the folder differs. Another client's
  move between that comparison and the write is lost.
- **Folder rename.** Items refer to the folder's ID and stay in it. Bitwarden's
  apps nest `Work/Mail` below `Work` by name alone. A rename changes one folder,
  so folders named below it keep their names and may show elsewhere until
  they are renamed too. The earlier name is kept like a replaced value.
  Vault stores the encrypted folder before it sends, and `list_item_history`
  lists the earlier names for the folder's ID. Renaming back restores one.
- **Secure note.** The text comes from the client and stays readable for every
  client. The tool is for ordinary text and says so. Recludat cannot detect a
  secret in free text. The new item is encrypted and found again in the same
  way as a new login.
- **Folder deletion.** The owner allows it only for an empty folder. The
  provider itself deletes a folder with items too, and they lose their folder.
  An item counts in every state, so also in the archive or the trash. Vault
  checks the items that it can read and the names of the other folders. A folder
  named `Work/Mail` keeps `Work` from being deleted, because Bitwarden's apps
  show it inside. Then it reads the whole account once more, right before the
  request. It looks for the folder in every item, also of an unsupported type,
  and refuses if any folder was added, renamed or removed. While a deletion has
  no known result, Recludat puts no item into that folder, and the reverse. Two
  gaps remain. Another client can add an item after that last read, and the
  provider can withhold items from this client version, by type or by a rule of
  an organization. No item is deleted in either case. It only loses its folder.
  Recludat keeps no copy, because an empty folder has nothing but its name.
- **Other kinds.** `create_item` takes the properties of exactly one kind.
  The owner decided on 2026-12-24 that every kind of item can be created and
  that hiding means only that no tool returns the value. A new item is encrypted
  and found again like a new login. Reads show
  [everything but its secrets](management.md#item-details).
- **SSH key.** A new item can take an existing private key, under the same rules
  as [a replaced one](#replacing-values). Without one, Vault generates an
  Ed25519 key with the SDK, as the official clients do. The private key then
  never passes through the MCP client or its model provider.
- **Types that the server does not show.** The hosted server accepts a new bank
  account, driver's license or passport even while it
  [leaves these types out of every sync](https://github.com/bitwarden/server/blob/1115778cd68190375a909d700483ba70c0d7e9bd/src/Api/Vault/Controllers/SyncController.cs#L203).
  No client could then show or delete the item. Vault therefore reads the
  server's configuration right before the request and refuses with
  `type-not-offered` unless the flag `pm-32009-new-item-types` is on. On
  December 25, 2026 it was off on `bitwarden.com`. Vaultwarden 1.38.0 would show
  the items, but reports the flag only if its administrator sets it. The
  official clients use the same flag to offer the types.
- **Hidden field.** The same decision lets `add_field` append a hidden field. No
  tool returns its value. As with every new field, its name must be unused.
- **Generated secrets.** `generate` of `add_field` and `set_item_values` also
  creates the value of a hidden custom field, with the same rules as for a
  password, so that an agent need not invent a passcode and send it through the
  MCP client. Such a value may have only 4 characters, because sites ask for
  PINs. A visible field is refused, since the item read would show the value. A
  value that by chance looks like an authenticator key is made again, because
  Vault would take the field for one and never release it to a Worker.

### Change records

Bitwarden's password history has a value and a time, but no author. Recludat
therefore keeps its own record of
[each change that it sends](https://github.com/risu729/recludat/issues/5). The
owner decided on 2026-12-24 to keep records of all operations for one year and
to offer the read tool `list_changes`, also through the MCP Portal.

- **Content.** A [record](../workers/vault/receipts.mjs) in Vault has a random
  operation ID, the time, the operation, the ID of the item or folder, the
  result and the provider's revision date seen just before and just after. It
  has no name, value, field name or fingerprint. The operation ID, the user ID,
  the item or folder ID and the time are readable in Vault's database. The rest
  is protected with Vault's key.
- **Writing.** Vault inserts the record in the same transaction as the journal
  entry, before it sends. A refused call leaves no record. An interruption just
  before the send can leave one for a change that never left. The journal
  entry ends after a day and prevents a second send. The record only informs.
- **Settling.** A later change call settles an open entry and its record, and so
  does [the alarm](../workers/vault/settling.mjs) of the object, 60 seconds
  after the change. The alarm only reads the account and never sends the change
  again. It does not refresh an expired session either: if the answer to that
  got lost, the connection would end without anybody having asked for something.
  After a failure it waits as long again as the change is old, but six hours at
  most, or until a client has read the account. A record that is still open when
  the owner revokes the account stays `unknown`, because its journal entry is
  gone.
- **Attribution.** `changedBy` is `recludat` only for a `done` change if the
  provider accepted the request, or if the fresh read found new ciphertext that
  Vault had produced. Archiving, moving, deleting a folder and the favorite mark
  produce none. In an item without the sealed format neither does removing a URI
  or clearing a value that has no history. Another client can cause the same
  state. If the provider's answer to such a change was lost, `changedBy` is
  `unknown` although the result is `done`. An accepted request does not exclude
  that another client set the same state a moment earlier, between Vault's
  comparison and the write.
- **No conclusion about others.** The tool never names another editor, and a
  revision date does not identify one. Not every change advances the date. A
  record may have been deleted or have expired. `client` is always `unknown`,
  because all MCP clients behind the Portal share one grant.
- **Access.** Records are read like items, with the owner's sign-in, and only
  while an account is connected. They are listed for that account's user ID, so
  a new enrollment of the same account shows them again. Any client that can
  read the vault can read all of them. Listing contacts no provider and changes
  nothing.
- **Deletion.** An alarm deletes a record after one year. The owner page deletes
  all records together with the kept item versions.

For a change that replaced a value, the operation ID is also the version in
`list_item_history`.

### Operations outside the tools

These decisions cover the remaining
[client features](https://github.com/risu729/recludat/issues/11).

| Operation | Decision |
| --- | --- |
| Changing the name, type or order of custom fields, removing one | Excluded. This could reveal a hidden value or make a later restore ambiguous. |
| Permanent deletion of items, emptying the trash, vault purge, deleting a folder with items | Excluded. Bitwarden's clients do this. |
| Bulk changes | Excluded. One call changes one item. |
| Import, export, sharing, collections, organization items and administration | Excluded. They change who can read items or move the whole vault. |
| Reading passwords, hidden values, earlier ones of either, TOTP seeds and private keys | Excluded. [Their length and kinds of characters](management.md#hidden-values) are shown. |
| Passkey creation | Not offered. The site waits for the browser to create the key. |
| Attachments and Send | Deferred, except for the names and sizes of an item's files. Contents and shared links need their own disclosure rules. |
| Cloning | Not offered. The owner decided on 2026-12-24 to add only favorites, folder rename and secure notes at first, and later the creation of every kind. |
