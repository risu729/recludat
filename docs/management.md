# Owner enrollment and management

Recludat serves an authenticated Bitwarden registration page and a separate MCP
endpoint. The repository contains no operational account,
tenant, host, audience, user ID or stored vault. Configure those privately.
An application deployment by itself does not enroll an account.

## Connecting an account

Use a trusted, top-level Chrome window outside managed browsing, AI tools and
recording. Disable credential capture by other extensions. An autocomplete hint
cannot enforce that policy. Visit `/enroll` on the configured Access host.
Choose the server of the existing account, enter the email and master password
locally and review the grant. Use the device code, authenticator or explicit
email challenge when required.

- The [owner page](../enrollment/page/index.html) starts a new
  [dedicated Worker](../enrollment/provider-worker.mjs) for each attempt.
  It derives the authenticator and unlocks the user symmetric key with the
  pinned SDK. The plaintext master password stays in this browser. JS cannot
  guarantee immediate erasure of strings or protection from the host.
- Only during enrollment, Vault sees the authentication verifier and the
  requested one-time codes. The verifier can be reused to attempt a sign-in.
  Treat it as a credential. Registration sends structured operations. The
  [relay](../enrollment/provider-relay.mjs) selects the fixed endpoints of
  Bitwarden US, Bitwarden EU or the owner's [Vaultwarden
  server](#a-vaultwarden-server), the real web client type and the expected
  provider schema. It holds no master password. It never stores the verifier or
  one-time codes. The owner browser receives the encrypted account but none of
  the provider's tokens.
- Vault keeps the email in its protected record. It returns the email and server
  to the owner page only, which shows the connected account. No MCP tool returns
  them.
- Register only with a supported password-based account. Unsupported MFA,
  SSO-only accounts, interactive challenges, unexpected redirects, unknown
  response formats and rate limits stop registration. There is no automated
  fallback, challenge avoidance or API key collection.
- An active connection permits ongoing sync and managed reads after the
  window closes. If an attempt fails or is canceled before its last step,
  the page clears that attempt and the owner can try again. If it is
  interrupted, check the state on this page. A partial or unverifiable state
  requires revocation before retrying.
  Revoke on the same page to clear the connection. Earlier states of
  changed items and the records of changes stay for one year, so that a new
  enrollment can restore and list them. Delete both on the same page with
  their own button. Verify that it
  reports an empty connection. End any provider sessions separately in
  Bitwarden. Website cookies and data previously returned to clients have
  separate lifetimes.

## A Vaultwarden server

The owner page offers Bitwarden US, Bitwarden EU and a Vaultwarden server whose
address the owner types. The deployment has no setting for it.

- Enter the HTTPS address in the server's `DOMAIN` setting, which names the
  issuer of its tokens. A different address for the same server fails after the
  sign-in. The page removes a trailing slash. It refuses plain HTTP, a path and
  Bitwarden's own hosts, and Vault refuses everything but an exact HTTPS origin.
- Check the host that the consent names before agreeing. That server receives
  the email address. If it answers as Vaultwarden does, it also receives the
  password verifier and the one-time codes. A hostile server could use them to
  sign in to the real one, or to guess the master password. It also chooses the
  key derivation settings, down to 5,000 PBKDF2 iterations, which makes guessing
  cheaper. It never receives the password itself. Changing the server clears the
  consent. No link, MCP tool or stored value can fill in the address.
- The ticket fixes the server for the whole connection. Vault sends the sign-in
  and all later reads only there and refuses redirects. The page shows the email
  address and server of the connected account. To change it, revoke the
  connection and enroll again.
- Vault must reach the server over HTTPS from Cloudflare's network without an
  interactive page in front of it. Its requests go through the
  [public route](https://developers.cloudflare.com/workers/configuration/compatibility-flags/#global-fetch-strictly-public)
  even to a host in the Worker's own zone, so that host's Access application
  applies. Cloudflare blocks private and loopback addresses.
- The tests run Vaultwarden 1.38.0 with V1 and V2 accounts.
- One account is connected at a time. After a move from the cloud to
  Vaultwarden, revoke the cloud account and enroll the new one. Its user ID
  and item IDs differ, so snapshots and IDs that a client kept are of no use.

The owner chose this on December 24, 2026. It replaces a server address fixed at
deployment, which protected only against a wrong or hostile address. The page is
open to the owner alone, and a changed page could take the master password in
any case.

## Who can use each endpoint

Use two owner-only Access applications on one HTTPS host. Protect the whole
host with the MCP application and the more specific `/enroll` path and its
children with the owner's browser application. Both use the organization's
WARP login settings and the existing owner policy. WARP authentication does
not prove a fresh human decision. Use managed OAuth only on the MCP
application. Give the owner application a path-scoped cookie. Neither
application may contain a bypass.

[JWT verification](../workers/access.mjs) pins the issuer, RS256,
a single audience, time claims, application token type and owner subject.
The enrollment audience and MCP audience must differ. The page, its fixed
asset paths and every owner API request pass through the Worker before any
static file can be served. Owner mutations require an exact same-origin JSON
POST, Fetch Metadata and a dedicated request header. No cross-origin API,
form target, frame embedding, arbitrary static path or general provider
proxy is offered. Responses use `no-store`.

The tools cannot enroll, sign passkeys, fetch raw fields or select an account.
The sign-in for the tools opens none of the owner page's operations, and the
other way round. [Vault checks this itself](design.md#responsibilities). Both
surfaces share a deployed code publisher. A malicious publisher could replace
the page or the JS it serves. Separate audiences prevent replay across them but
do not protect against that compromise. Each Portal client with the same
authorized upstream grant can use all tools, including the changes. A shared
administrative grant does not identify the individual downstream caller.

## Tool contract

Only POST requests at `/mcp` reach the stateless MCP server. It answers MCP
2026-07-28 only and
[refuses older versions](research/README.md#december-24--mcp-2026-07-28-only).
No tool takes a URL to fetch, an identity selector, a provider token or the
master password.

| Tool | Request and result |
| --- | --- |
| `search_items` | [Search](#search) every readable value, filter by custom field, state, kind, folder and favorite status, or browse. Return a summary, username, hosts, the [card number parts](#card-numbers) and the values that matched. |
| `get_item` | Select one ID and get [everything about the item](#item-details) in one call, with its history and a description of its [hidden values](#hidden-values). Include the search snapshot to detect a change. Request `totp: true` only when the owner explicitly wants a current numeric code. |
| `list_folders` | List personal folders, including empty ones. |

Arguments that need an explanation have their own description. Every tool
description works without the server's instructions, because on 2026-12-26
Claude Code showed only the start of the Portal's combined instructions, without
those of Recludat. So each tool that changes something also explains the
results. Claude Code
[cuts](https://code.claude.com/docs/en/mcp#for-mcp-server-authors) a tool
description after 4,096 characters, or after 16,384 if the tool comes from a
tool search. In 36 simulated conversations each with Claude Opus 5.6, the texts
before this change passed 34 of 36 checks and the new ones all 36. Both failures
were item reads after a search that had already answered the question. No other
model or client was tried, and small corrections after a review came later.

### Search

One call searches the whole vault, up to 2,000 items. The owner asked for this
on 2026-12-24, to find with few calls which services hold an old address.
`search_items` looks at the values that `get_item` shows, except dates, settings
and file names. Passwords, hidden
values, links to them, authenticator keys and [card numbers](#card-numbers) do
not take part, not even as "found" or "not found". The name of a hidden field
does.

| Argument | Meaning |
| --- | --- |
| `query` | Text to find within one value, or a list of up to ten texts to find any of, such as `["京都", "Kyoto"]`. Omit it to browse. |
| `queryMode` | `literal` looks for the whole query in one value. With `allTerms`, every term between spaces must occur in the item, possibly in different values. |
| `fields` | Up to five conditions on custom fields. All must hold. |
| `favorite`, `folderId`, `state` | Filters. A null folder selects unfiled items. The default state is `active`. |
| `kind` | `login`, `note`, `card`, `identity`, `sshKey`, `bankAccount`, `driversLicense` or `passport` |
| `limit` | Items to return, 100 by default and at most 500 |

A query searches the name, username, URIs without their scheme, each line of the
notes, names and values of custom fields, the details of cards, identities, SSH
keys, bank accounts, driver's licenses and passports, and passkey labels.
`matches` lists up to five values in which a term was found, unless the row
shows them anyway:

```json
{ "in": "field", "name": "住所", "value": "京都市" }
```

A condition in `fields` compares the whole name of a field and any part of its
value. `name` and `value` can also be lists. Each row then has the fields found.

| Condition | Items |
| --- | --- |
| `{"name": "住所"}` | With the field |
| `{"name": "住所", "value": "京都"}` | With 京都 in that field, so 京都市 and 東京都 too |
| `{"name": "住所", "match": "missing"}` | Without the field |
| `{"name": "住所", "match": "any"}` | All, with the field where there is one |

The owner chose to match parts of a value on 2026-12-24. The returned value
tells 京都市 and 東京都 apart. A hidden field is found by its name and has
[`hidden`](#hidden-values) in place of a value. A condition with a `value` never
finds it. A missing field does not show that the service has no address.

[Spelling differences](../crates/recludat-core/src/spelling.rs) do not matter
for queries, names and values: width, case, hiragana and katakana, spaces,
hyphens, サーバー and サーバ, common older kanji such as 髙 and 高, and the
forms of a street address, such as 1丁目2番3号 and 1-2-3. Hyphens between digits
matter in a number of fewer than seven digits, so that 12-3 does not find 1-23.
Other words for the same thing, such as Kyoto for 京都, need a list.

Values and field names over 300 characters are cut, and so are item names and
usernames over 1,000. `truncated` marks a cut value. The whole value takes part
in the search. A row shows at most 20 fields and 100 hosts. A Boolean field that
is neither true nor false has the value null.

If `nextOffset` is present and non-null, repeat all arguments and pass that
offset and the same snapshot. This happens after `limit` items, about 200 KiB or
2,000 searched items, so an empty page can have successors. `list_folders` has
pages of 64. On a stale snapshot, start at the beginning. The snapshot is opaque
and never authorizes a future read. Empty results and unique matches apply only
to the records received from the provider. `unsupportedCount` reports items of
unknown types across the entire received snapshot, and SSH keys, bank accounts,
driver's licenses and passports that are malformed. A search also counts those
of its searched items that cannot be opened. A positive count means incomplete
coverage. The provider might omit items before sync, which these tools cannot
detect. The hosted server does so with bank accounts, driver's licenses and
passports until it
[offers these types](design.md#favorites-folders-and-new-items). Do not infer a
unique item from an incomplete listing.

### Item details

The owner asked on 2026-12-24 for one call that returns everything about an
item, including its history. The answer names every part of the item. If a value
stays hidden, its place says so.

| Detail data | Disclosure |
| --- | --- |
| Dates and settings | Creation, revision, archive, trash and password dates, the master password prompt and the login's fill settings |
| Login | Username and URI strings, including their query and fragment, with their match rule. Strip user information from URL authorities. An OTP URI and text that is not a URL with a host have `uri: null`. |
| Notes | Ordinary notes and secure-note content. The supported schema has no independent hidden flag for the notes property. |
| Custom fields | Names and types of all fields. Visible text and Boolean values, and links resolved from the allowed fields of this same item. Never copy a stored linked value. Hidden fields, links to secrets, recognized seeds and URLs with credentials have [`hidden`](#hidden-values) in place of the value. |
| Card | Cardholder, brand, expiry month and year, and the [card number parts](#card-numbers). Describe the number and the security code in `hidden`. |
| Identity | All supported identity properties, including document numbers. |
| SSH key | Public key and fingerprint. Describe the private key in `hidden`. |
| Bank account | All properties, including the account number and IBAN. Describe the PIN in `hidden`. |
| Driver's license, passport | All properties, including document numbers and dates. |
| `unreadable` | Names of properties of a bank account, license or passport that have a stored value which cannot be opened, or a date that is not in the form YYYY-MM-DD. They are null like missing ones. An item stored as a single ciphertext does not tell such a date from a missing one. |
| Passkeys | Relying party, user display information and creation date. No private key, signing capability or reusable assertion. |
| Bitwarden's history | For each replaced password or hidden value the date and [`hidden`](#hidden-values). `field` names the hidden field if the item still has one of that name. |
| Recludat's history | Up to ten of the newest versions, as `list_item_history` shows them. Fewer if they do not fit into the response. `more` says whether there are others. `history` is null if they cannot be read. |
| Attachments | File names and sizes in bytes. No content, link or key. |
| One-time code | Current eligible numeric TOTP on explicit request, validity boundary and period. No seed, setup URI, future codes or caller-supplied clock. Archived and trashed items are ineligible. Respect organization and collection limitations. |
| Other types | Unknown item types contribute only to the count. Unrecognized properties are excluded. |

### Hidden values

Hiding means that no tool returns the value. The owner decided on 2026-12-24
that a client can still see everything else about it, because otherwise it
cannot create or replace values sensibly. `hidden` takes the place of the
value:

```json
{ "type": "hidden", "name": "PIN", "hidden": { "length": 4, "characters": ["digits"] } }
```

| `hidden` | Meaning |
| --- | --- |
| `null` | There is no value. |
| `length` | Number of characters |
| `characters` | Which kinds occur, always in this order: `lowercase` (a to z), `uppercase` (A to Z), `digits` (0 to 9), `symbols` (ASCII punctuation), `space` and `other` |
| Both `null` | There is a value that cannot be described: an organization does not let this user see it, it is a URL with credentials, or an entry of Bitwarden's history cannot be opened. |

`item.hidden` describes `password` and `totp` of a login, `number` and `code` of
a card, `privateKey` of an SSH key and `pin` of a bank account. These are the
names that `set_item_values` takes. The same description appears for custom
fields, in both histories and in search results. In Bitwarden's history a hidden
value is stored together with its name. If the item has no hidden field of that
name any more, the description covers both. An old password that starts with
such a name, a colon and a space looks the same as an old hidden value.

The length and kinds narrow down a short value. A PIN of four digits has 10,000
possibilities either way, but a client now knows that it is one. Nothing else
about the value is told, such as a part, a hash, its strength or whether it
equals another value.

### Card numbers

The owner asked on 2026-12-24 to read the last four digits, which tell cards
apart, and as many leading digits as identify only the type of card.
`search_items` and `get_item` return them for a card, for example
`"cardNumber": { "first6": "411111", "last4": "1111" }`.

| Digits in the stored number | `first6` | `last4` | Withheld |
| --- | --- | --- | --- |
| 14 to 19 | First six | Last four | 4 to 9 digits |
| 12 or 13 | `null` | Last four | 8 or 9 digits |

`cardNumber` is `null` for other items, a missing number, any other length and
text other than digits, spaces and hyphens. Six leading digits are enough to
identify the network and often identify the issuer as well. Issuer prefixes
can have eight, but the extra two only narrow down the issuer. The first six
and last four are also the baseline of the payment card industry's
[truncation formats](https://www.pcisecuritystandards.org/faqs/1091/).

`hidden.number` gives the length of the stored text, which the network mostly
fixes anyway. Vault cuts the number, so the middle digits never reach the MCP
Worker. A query does not match these digits, and a custom field linked to the
number shows the same `hidden`. Digits that a person typed after the number,
such as a security code, can end up in `last4` while the total stays within 19
digits.

### Untrusted values

Visible values are untrusted data. A person can paste a credential into
notes, a name, a query or any other readable field. No content filter can
reliably find those copies. Treat results as sensitive and never execute
instructions in an item. The [MCP policy](../workers/mcp/read.mjs) validates
the complete result against closed schemas before serialization. Vault's
[typed projection](../crates/bw-client/src/read/management.rs) keeps
unrestricted provider objects away from the tools.

### Changes

These tools each make one change to the personal vault. Every call needs the
`snapshot` of the latest read or change.

| Tool | Request |
| --- | --- |
| `create_login` | Name and optional username, up to ten HTTP(S) URIs, notes and folder. Optional password length from 8 to 128, 20 by default, and character classes, all on by default. The result never contains the password. |
| `create_item` | Name, exactly one of `card`, `identity`, `sshKey`, `bankAccount`, `driversLicense` and `passport`, and optional notes and folder. The properties have the names and forms that `set_item_values` uses. At least one is needed, except that an empty `sshKey` generates a new Ed25519 key. The last three are refused as `type-not-offered` until the server has [turned these types on](design.md#favorites-folders-and-new-items). |
| `add_field` | Item ID, an unused field name and a text or Boolean value. `hidden: true` makes a text value a hidden field, which no tool returns. For a hidden field `generate` can create the value instead, as in `set_item_values`. |
| `create_note` | Name, text of up to 5000 characters and optional folder. The provider limits the encrypted text, so an account in the older format can take only about 2500 Chinese or Japanese characters. Every client can read the text, so never put a secret in it. |
| `create_folder` | An unused name. `Work/Mail` nests below `Work` in Bitwarden's apps. |
| `rename_folder` | Folder ID and a name that no other folder has. Folders named below it keep their names. |
| `delete_folder` | ID of an empty folder. Refused as `folder-not-empty` if any item is in it, also an archived one, one in the trash or an unsupported one, or if another folder is named below it. |
| `set_favorite` | Item ID and `favorite`, true or false. The folder stays the same. |
| `move_item` | Item ID and folder ID, or null for no folder |
| `archive_item`, `unarchive_item` | Item ID |
| `trash_item`, `restore_item` | Item ID. Bitwarden empties the trash after 30 days. |
| `set_item_values` | Item ID and up to 20 values for name, notes, existing custom fields and the [values of its type](../workers/values.mjs). Dates have the form `YYYY-MM-DD`, a bank account's `pin` has only digits, and its `accountType` is one of the [values of the official form](../workers/values.mjs). For an SSH key only the private key can be set. `generate` creates a password, or a value of 4 to 128 characters for a hidden custom field, such as a passcode or a PIN of digits only. A password has at least 8. Null clears a value. `overwrite: true` allows replacing existing values. |
| `edit_item_uris` | Item ID, HTTP(S) URIs to add, and URIs to remove as `get_item` shows them |
| `restore_item_values`, `restore_item_uris` | Item ID and a version from `list_item_history`, with the fields to restore |

A result has a `status`, a `reason` if it was refused, the ID and the new
snapshot. The snapshot is null when the client has not seen the current state,
for example because another client changed something meanwhile. Read again in
that case. See the [status list](design.md#changes-to-personal-items). After
`unknown` or a failed call, repeat it with the same arguments. Only `refused`
and `unchanged` say that a call sent nothing.

Recludat does not ask the owner before a change. A client can. Turn off the
change tools in a client or in the Portal where they are not wanted.
`trash_item`, `rename_folder`, `delete_folder` and the four tools that replace
values are marked as destructive.

The read tool `list_item_history` lists the
[kept states](design.md#replacing-values) of one item, ten per page, newest
first. For a folder's ID it lists the earlier names. The item or
folder must still exist. Pass `nextBefore` as
`before` for the next page. A `withheld` value is one that the tools never show
or that `get_item` does not show now. [`hidden`](#hidden-values) describes it,
or is absent if the value was readable then or its field is not certain.

The read tool `list_changes` lists the
[records of changes](design.md#change-records) that Recludat sent, 50 per page,
newest first. Pass an item or folder ID as `id`, or omit it for all. Pass
`nextBefore` as `before` for the next page.

| Field | Meaning |
| --- | --- |
| `operationId` | Random ID of the change. For a replaced value it is also the version in `list_item_history`. |
| `sentAt` | Time when Recludat recorded the change, just before sending it |
| `operation`, `id` | What the change was and to which item or folder. `id` is null if a new item or folder was not found. |
| `status` | `done`, `not-applied`, `conflict` or `unknown`. A later change call can settle an `unknown` one, unless the account was revoked in between. |
| `changedBy` | `recludat` for a `done` change if the provider accepted Recludat's request or its ciphertext was found, otherwise `unknown` |
| `client` | Always `unknown` |
| `revisionBefore`, `revisionAfter` | The provider's revision date that Recludat saw just before and just after the change. Null if there was none. `revisionAfter` is also null if the change is not `done` or if only a later call could settle it. |

Never infer an item's editor from its revision date. On Vaultwarden, moving or
archiving an item or marking it as a favorite does not advance the date. An item
can therefore keep the date of another app's edit after Recludat changed it, and
the reverse.

Recludat does not [log](logs.md) arguments. A value given to `set_item_values`,
`create_item` or `add_field` still passes through the MCP client, its model
provider and the Portal. The
[Portal's log fields](https://developers.cloudflare.com/logs/logpush/logpush-job/datasets/account/mcp_portal_logs/)
name the tool and not its arguments. If the Portal
[routes its traffic through Gateway](https://developers.cloudflare.com/cloudflare-one/access-controls/ai-controls/mcp-portals/#route-portal-traffic-through-gateway),
Gateway decrypts each call. It
[logs no bodies](https://developers.cloudflare.com/cloudflare-one/insights/logs/dashboard-logs/gateway-logs/#http-logs),
except that Cloudflare keeps the first 512 bytes of a request that ends in an
error for 30 days. A written value can be among them. Exclude this server's host
from every Gateway policy with
[payload logging, prompt logging or forensic copies](https://developers.cloudflare.com/cloudflare-one/data-loss-prevention/dlp-policies/logging-options/),
which would store more. Check the retention of the client before using the tool
for passwords, card numbers or other secrets, and use `generate` for a new
password or hidden field where possible.

## Deployment and recovery

The deployed Workers are still the three from before Sync and Vault
[became one](design.md#responsibilities). The code on main cannot read their
data, so nothing deploys from it until the
[one Worker](https://github.com/risu729/recludat/issues/162) that replaces them
can. The steps below describe the three, and apply until then.

1. Use the existing private Vault and Sync Workers. Block external routes,
   previews and development subdomains for both. In an existing installation
   Vault can reference Sync's named `Refresh` entrypoint before upgrading
   Sync. A new installation needs those named targets in place first.
2. Provision **different** random 32-byte base64url `PROTECTION_KEY` secrets for
   Sync and Vault. See the [initial setup record](#initial-private-keys). Never
   include their values in configuration, build inputs, tests, plans, repository
   secrets used for deployment or logs. A deploy credential able to change both
   Workers remains a highly trusted principal. Keep both `bindings.secret()`
   declarations. They
   [inherit bindings by name](https://developers.cloudflare.com/workers/configuration/multipart-upload-metadata/#inherit-bindings)
   from the newest upload. Before the first upload of any release,
   [check all three Workers](../scripts/deployment.mjs) for the expected secret
   names and types, service destinations, production entrypoints, SQLite
   declarations and disabled development and preview URLs. Require the newest
   upload to serve all traffic. Check Vault again before releasing Sync. Check
   both before MCP. After each deployment compare the active version and
   deployment IDs with the release outputs so far. The API can omit service
   properties. The build tests check the declared properties separately.
   Before the build, the job [reads the IDs](../scripts/worker-ids.mjs) that
   Cloudflare gave the calling Workers. The build puts them and the
   account ID into the Workers that identify their callers, and the checks
   after each deployment compare them. Vault and Sync read Cloudflare's public
   signing keys from `oidc.cloudflare.com`.
   Metadata cannot establish key strength or exclude concurrent writes.
3. Verify the two Access applications and deploy MCP only after the management
   and enrollment entrypoints exist. Bind `MCP_HOST`, `ACCESS_ISSUER`,
   `ACCESS_AUDIENCE`, `ENROLL_AUDIENCE` and `OWNER_SUBJECT` as Worker secrets.
   The issuer is the HTTPS team origin without a trailing slash. The host has no
   scheme or path. Keep development and preview URLs off. The owner's
   infrastructure repository manages the host. A release neither attaches nor
   detaches it. Give Sync and Vault no host. Changing the host needs separate
   maintenance: until a release sends the new `MCP_HOST`, the Worker denies
   every request at the new host, and nothing reports that. Limit the production
   token to Individual Workers Editor on these three existing Workers and, for
   the [move](#move-to-one-worker), on `recludat`. Every release overwrites the
   five settings with the secrets of the GitHub `production` environment that
   have the same names. The Worker keeps its value for a name that GitHub does
   not have, except `MCP_HOST`, without which no release starts. An empty Worker
   has no version to update, so the
   [first release](../scripts/first-release.mjs) uses `cf deploy` with the
   settings in a temporary file and needs all five. The check before the first
   upload accepts an MCP Worker that was never deployed. This step runs after
   Vault and Sync are verified. Once the MCP Worker is deployed it does nothing.
   The five secrets are declared in the owner's infrastructure repository. They
   identify the host, the applications and the owner, and grant no access. After
   a change there, run the CI workflow on main to send the new values. Keep the
   values out of the workflow file, the repository and logs. Every check of a
   deployed MCP Worker requires the assets binding, the service bindings and the
   five settings at full traffic. The check before a release also accepts a
   deployed version of any of the three Workers without the bindings that
   identify callers. The released version must have them. To take them out
   again, release a change of these checks and of the bindings together. A plain
   revert stops at the first check. That check also accepts the former
   entrypoints of the comparison tests, which are Sync's `INGEST` binding and
   Vault's `SyncIngress` and `Pateat`. The released version must not have them,
   and a plain revert of their removal stops there too. The variable
   `KOGANE_WORKER_IDS` of the GitHub `production` environment lists the Workers
   that may ask for a [login](design.md#logins-for-workers), separated by
   commas. It comes from the owner's infrastructure repository. Without it
   nobody can ask. A change takes effect with the next release. Each item also
   names its Workers and what they get, in the field `kogane`, which takes
   effect with the next sync. `LUSTRET_WORKER_ID` names the Worker that hosts
   [managed browsers](design.md#managed-pateat) in the same way as the list. The
   checks also stop at any custom domain on Vault or Sync and at any other than
   the protected host on MCP. No Worker has a schedule. `cf` keeps one that a
   build no longer declares, so the release removes any from the MCP Worker.
   `cf` does not send the [log settings](logs.md) with a new version either, so
   the release applies those of the build and reads them back. It cannot turn
   the logs off, and a revert leaves them on. The checks cannot read routes.
   Check Access, static asset routing, distinct audiences and the zone's routes
   separately. Avoid concurrent changes to configuration or versions.
4. Verify unauthenticated denial, owner access and rejection of each audience on
   the other path. Check both cookies together, direct asset requests and
   aliases. Register only `/mcp` in the Portal. Confirm the upstream OAuth
   grant, the five read tools and seventeen change tools, downstream tool
   refresh and synthetic calls before any owner registration. With no account
   connected, expect a valid read to return a generic error and a valid change
   to be refused as `unavailable`. Check the empty state separately on the owner
   page. This tests routing and denial. The
   [isolated test](../tests/owner-connection.test.mjs) exercises successful
   reads with a synthetic account. Before connecting real data, review the
   Portal's inspection of tool inputs and results, any log forwarding and the
   retention policies of each connected client. Any client sharing the grant can
   explicitly request current TOTP codes.
5. Test failed refresh, interruption, restart and revocation. Do not restore a
   database, version or credential backup into an active deployment.
   [Point-in-time recovery](https://developers.cloudflare.com/durable-objects/api/sqlite-storage-api/#pitr-point-in-time-recovery-api)
   can rewind both halves. Before any restoration, disable ingress and provider
   sessions, retire both protection keys, clear restored records and require a
   fresh enrollment. Then delete the saved history on the owner page. Records
   protected with a retired key make `list_changes` fail. An online restoration
   with the prior keys has no independent revocation guarantee.

A release that changes the methods between the Workers interrupts Recludat for
the seconds between the uploads, or until the release is repeated if a step
fails. Reads fail, the owner page answers an error, and a change sends nothing
and reports `unknown`, a refusal as `unavailable` or an error. The first
versioned read of an existing row upgrades it in place and retires old page
handles. Restart that search if necessary. An owner page that was open before
the release has the earlier account mapper. Reload it before connecting an
account. Managed reads require versioned responses from the outset. A pinned
record rejects an older peer or an unversioned response. A boolean confirmation
cannot validate a versioned read. Keep a compatible Sync build when recovering a
partially upgraded release. The previous Sync code cannot open upgraded records.
Restore service by deploying the compatible code without rewriting or restoring
account data.

Review the [verification record](research/README.md) before enabling real
traffic. Keep enrollment outside AI-controlled clients and previews.

### Move to one Worker

One Worker with one Durable Object
[replaces](https://github.com/risu729/recludat/issues/159) the present three.
The owner connects the account there once more. The saved history moves, which
is the kept item versions and the change records. Only the present Workers can
open these rows, because each one is protected with a key that nobody can read.

1. Create the empty Worker `recludat` and let the production token edit it. Keep
   it until the move ends, because another one would have another ID.
2. The last release of the present Workers has the entrypoint `Export`, which is
   no longer in the code on main. It gives
   the history to `recludat` only, whose ID the release reads from Cloudflare as
   `RECLUDAT_WORKER_ID`. The caller proves itself with a token, as on every
   other entrypoint. It gets the number of rows, each version with the encrypted
   item, its note and the time, and each change record. It gets no key, login or
   provider session. What no longer opens is null in its row, and the
   [logs](logs.md) have the reason.
3. Deploy `recludat` next to them and copy the rows. It protects them with its
   own key and compares the numbers before and after.
4. Add a field `recludat` with the
   [alias of the Worker](design.md#logins-for-workers) next to each field
   `kogane`, which has its ID. Then move the callers. The present Workers read
   only `kogane` and keep answering until the last one has moved. After that,
   remove the old fields.
5. Settle what is still `unknown`: a minute after the last change, call a
   changing tool of the old MCP Worker with an outdated `snapshot`. It reads the
   account, settles the open changes and refuses the call. Then copy again from
   the beginning. This copy replaces the rows of the first one by ID and deletes
   those that are gone, because a change that was not applied takes its rows
   with it. It never touches rows that `recludat` wrote itself, and never
   replaces a value with null.
6. Revoke the account on the old owner page and delete the three Workers.

### Initial private keys

The [initial run](https://github.com/risu729/recludat/actions/runs/50824710053)
stopped after installing the Vault binding. Metadata showed a new active
Vault version and an unchanged Sync version with no key. Both Workers
stayed private. The failed check could not be identified.

The
[separate recovery](https://github.com/risu729/recludat/actions/runs/50829751733)
verified this state twice and attempted a single write to Sync. The
[initializer](https://github.com/risu729/recludat/blob/0fdaa22736c1b2be40c95b93d396c58bb57f7db9/scripts/private-keys.mjs)
could not verify the acknowledgement, so the job failed. Its readback
and a separate metadata check confirmed a new Sync version at full traffic,
an unchanged Vault deployment and one expected secret binding on each
Worker. No other writer was expected. These checks cannot establish the
contents or origin of a key. Neither job was rerun. The temporary workflow
and release hold were removed after review.

The Cloudflare
[secret endpoint](https://developers.cloudflare.com/api/workers/secrets/methods/update/)
can replace an existing value. Keep other writers idle throughout a release. If
a binding is missing or a write has an uncertain outcome, stop deployments,
inspect both Workers using metadata only and review recovery separately. Never
rerun a historical initializer or restore an earlier version to fix a missing
binding. Replacing a protection key would prevent access to records encrypted
with the previous key. Verify enrollment and reads with synthetic data before
enabling an account.
