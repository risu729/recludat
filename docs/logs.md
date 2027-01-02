# Logs

The two Workers write to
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

| `message` | Worker | Other fields | Meaning |
| --- | --- | --- | --- |
| `tool` | MCP | `tool`, `ms`, `status`, `reason`, `error` | A call of a tool. `status` and `reason` are those that a [changing tool](design.md#changes-to-personal-items) returned |
| `arguments refused` | MCP | `tool` | The arguments did not fit the tool |
| `change not answered`, `answer of the change not valid` | MCP | `operation`, `error` | The agent got `unknown` |
| `sign-in refused` | MCP | `error` | The Access token was not valid or could not be checked. Other refused requests have only their status in Cloudflare's line |
| `request failed` | MCP | `error` | `/mcp` answered 500 |
| `owner request` | MCP | `operation`, `ms`, `error` | A step of the [owner page](management.md#connecting-an-account) |
| `owner page failed` | MCP | `error` | `/enroll` answered 409 |
| `account not shown` | MCP | `error` | The owner page could not name the connected account |
| `read` | Vault | `operation`, `ms`, `error` | A read for a tool |
| `change` | Vault | `operation`, `ms`, `status`, `reason`, `error` | A change for a tool |
| `change stopped`, `answer of the change lost` | Vault | `operation`, `sent`, `error` | Why a change has a `status` such as `unknown`. `sent`, only on the first, tells whether the provider may have got it |
| `history left out` | Vault | `error` | An item was read without its history |
| `browser` | Vault | `operation`, `ms`, `error` | A request of [managed Pateat](design.md#managed-pateat) |
| `login` | Vault | `operation`, `worker`, `status`, `ms`, `error` | A [login for Kogane](design.md#logins-for-kogane) and the ID of the Worker that got the answer |
| `login request not valid`, `login not answered` | Vault | `operation`, `error` | The Worker got `refused` or `unavailable` |
| `waited for a turn` | Vault | `ahead`, `ms` | A [provider read or change](design.md#turns) waited a second or longer. A request that joined a waiting read writes no line |
| `provider read` | Vault | `ms`, `error` | A read of the account from the provider. A [managed browser](design.md#one-provider-read-for-5-seconds) often needs none |
| `provider change` | Vault | `operation`, `answer`, `ms`, `error` | A change sent to the provider. `answer` is a result of [`sendChange`](../enrollment/provider-sync.mjs) |
| `provider refused or failed` | Vault | `status`, `sent`, `error` | The status with which the provider refused a change, or what failed |
| `change not sent` | Vault | `error` | The account changed before the request left |
| `kept version not read` | Vault | `error` | An earlier version is missing, expired or unreadable |
| `enrollment` | Vault | `operation`, `ms`, `error` | An operation of the owner page |
| `caller refused` | Vault | `audience`, `error` | The [token of the caller](design.md#responsibilities) was not accepted |
| `signing keys not read` | Vault | `audience`, `error` | The token could not be checked |
| `alarm` | Vault | `ms`, `error` | Expired data was removed |

An `error` is a fixed text of Recludat, such as `stale snapshot`, or the name of
another error, such as `TypeError`. Text before a colon names the step, as in
`sync: status 503`. `check failed` stands for each check without a text of its
own. `remote` after a name means that the called Worker failed. Its own log then
has the reason, at the same time.

Cloudflare adds a line for each request, call and alarm, with its result and
time. `$metadata.requestId` joins it to the lines of Recludat.

## What is in them

[The logger](../workers/log.mjs) gets only what Recludat made up itself: fixed
names, times, numbers and the IDs of Workers. An operation that a caller names
is written only if it is a known one. Of a foreign error only the name or the
code stays, because its message can quote its input. No line has a value, name,
username or address from the vault, an argument of a tool, a token, a key, the
email of the account, or the ID of an item or folder.

Cloudflare's lines have the address and headers of a request, and for a call
between the Workers the name of the method without its arguments. They never
have a body. `/mcp` and `/enroll` take all input in the body. A caller could
still add a query, so `redactQueryString` hides it. Cloudflare
[hides](https://developers.cloudflare.com/workers/observability/logs/workers-logs/#fetch-request-data)
the Access token and the owner's email in the headers. The name of the called
tool and the address of the client stay.

The configuration keeps traces off. They would add the address of each request
to the provider, which has the ID of an item.

A [test](../tests/owner-connection.test.mjs) enrolls accounts and reads and
changes items through the two built Workers, and collects all that they log.
It compares this with every text of at least four characters that a tool or
another Worker got or returned, the credentials and the keys. It also fails on
the form of a token or an ID, on an `error` that is not a text in the source or
the name of an error, and on a property or a `message` that is not known here.
