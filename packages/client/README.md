# @risu729/recludat-client

Use the standalone client in a trusted managed extension. Bundle the
`@risu729/recludat-client/wasm` asset locally, compile it and call
`initSync({ module })` once. Supply
`createClient({ connectionId, userId, exchange })` with a trusted exchange bound
to that account. The host authenticates and checks revocation on every request.
No endpoint, login or storage is included.

`catalog()` verifies every page before returning a snapshot. Use the returned
snapshot for `field` and `assertion` and validate the application-specific
result before use. An optional `exchangeUsernames` lets
`usernames(snapshot, items)` read the usernames of 1 to 32 distinct items with
one shared freshness check. It answers all of them in order or none. Its host
must check the account before and after the reads. Reject a failed attempt and
fetch a new catalog. Never expose the exchange or credential results to a page,
logs or persistent storage.

See the [protocol and source](https://github.com/risu729/recludat) for the
host contract and build instructions. MIT licensed.
