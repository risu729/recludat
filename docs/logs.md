# Logs

Recludat writes to
[Workers Logs](https://developers.cloudflare.com/workers/observability/logs/workers-logs/).
Cloudflare keeps the lines for seven days, and only the owner's account can read
them: in the dashboard under Observability, or with a query to the
[API](https://developers.cloudflare.com/api/resources/workers/subresources/observability/).
The owner turned them on on 2026-12-26, on the condition that no value of the
vault gets into them.

## Finding what went wrong

Every caller of Recludat gets the same answer to any failure. The reason is in
the logs only. Each line is an object with a `message`. A line with an `error`
is a failure, and `$metadata.level = "error"` finds them all. `ms` is how long
the operation took, including its wait for others.

| `message` | Other fields | Meaning |
| --- | --- | --- |
| `tool` | `tool`, `ms`, `status`, `reason`, `error` | A call of a tool. `status` and `reason` are those that a [changing tool](design.md#changes-to-personal-items) returned |
| `arguments refused` | `tool` | The arguments did not fit the tool |
| `change not answered`, `answer of the change not valid` | `operation`, `error` | The agent got `unknown` |
| `sign-in refused` | `error` | The Access token was not valid or could not be checked. Other refused requests have only their status in Cloudflare's line |
| `request failed` | `error` | `/mcp` answered 500 |
| `owner request` | `operation`, `ms`, `error` | An operation of the [owner page](management.md#connecting-an-account) |
| `owner page failed` | `error` | `/enroll` answered 409 |
| `account not shown` | `error` | The owner page could not name the connected account |
| `read` | `operation`, `ms`, `error` | A read for a tool |
| `change` | `operation`, `ms`, `status`, `reason`, `error` | A change for a tool |
| `change stopped`, `answer of the change lost` | `operation`, `sent`, `error` | Why a change has a `status` such as `unknown`. `sent`, only on the first, tells whether the provider may have got it |
| `history left out` | `error` | An item was read without its history |
| `browser` | `operation`, `ms`, `error` | A request of [managed Pateat](design.md#managed-pateat) |
| `login` | `operation`, `worker`, `status`, `ms`, `error` | A [login for a Worker](design.md#logins-for-workers) and the alias of the Worker that got the answer |
| `login request not valid`, `login not answered` | `operation`, `error` | The Worker got `refused` or `unavailable` |
| `waited for a turn` | `ahead`, `ms` | A [provider read or change](design.md#turns) waited a second or longer. A request that joined a waiting read writes no line |
| `provider read` | `ms`, `error` | A read of the account from the provider. A [managed browser](design.md#one-provider-read-for-5-seconds) often needs none |
| `provider change` | `operation`, `answer`, `ms`, `error` | A change sent to the provider. `answer` is a result of [`sendChange`](../enrollment/provider-sync.mjs) |
| `provider refused or failed` | `status`, `sent`, `error` | The status with which the provider refused a change, or what failed |
| `change not sent` | `error` | The account changed before the request left |
| `kept version not read` | `error` | An earlier version is missing, expired or unreadable |
| `caller refused` | `audience`, `status`, `error` | Vault did not accept the [proof of the caller](design.md#responsibilities). For the owner's sign-in, `audience` is `tools` or `enrollment`, and `status` the one that the router would answer |
| `signing keys not read` | `audience`, `error` | The token could not be checked |
| `alarm` | `ms`, `error` | Expired data was removed, and a change without a known result was looked up |
| `alarm not set` | `error` | The next such run may be missing until the next change |
| `open changes not read`, `open changes not settled` | `error` | The result of a change stays `unknown` for now, for example because the session has expired. The alarm [tries again](design.md#change-records) |
| `former history` | `versions`, `changes`, `unreadable`, `ms`, `error` | The [saved history](management.md#move-to-one-worker) of the former Workers was copied. `unreadable` counts the rows without a usable value. The copy is over only if it is 0 |

An `error` is a fixed text of Recludat, such as `stale snapshot`, or the name of
another error, such as `TypeError`. Text before a colon names the step, as in
`sync: status 503`. `check failed` stands for each check without a text of its
own. `remote` after a name means that the Durable Object failed. Its own line
then has the reason, at the same time.

Cloudflare adds a line for each request, call and alarm, with its result and
time. `$metadata.requestId` joins it to the lines of Recludat.

## What is in them

[The logger](../workers/log.mjs) gets only what Recludat made up itself: fixed
names, times, numbers and the aliases of Workers. An operation that a caller
names is written only if it is a known one. Of a foreign error only the name or
the code stays, because its message can quote its input. No line has a value,
name, username or address from the vault, an argument of a tool, a token, a key,
the email of the account, or the ID of an item or folder.

Cloudflare's lines have the address and headers of a request, and for a call to
the Durable Object or from another Worker the name of the method without its
arguments. They never have a body. `/mcp` and `/enroll` take all input in the
body. A caller could still add a query, so `redactQueryString` hides it.
Cloudflare
[hides](https://developers.cloudflare.com/workers/observability/logs/workers-logs/#fetch-request-data)
the Access token and the owner's email in the headers. The name of the called
tool and the address of the client stay.

The configuration keeps traces off. They would add the address of each request
to the provider, which has the ID of an item.

A [test](../tests/owner-connection.test.mjs) enrolls accounts and reads and
changes items through the built Worker, and collects all that it logs.
It compares this with every text of at least four characters that a tool or
another Worker got or returned, the credentials and the keys. It also fails on
the form of a token or an ID, on an `error` that is not a text in the source or
the name of an error, and on a property or a `message` that is not known here.
