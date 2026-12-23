# Comparing managed login usernames

December 21, 2026 UTC. In a synthetic comparison of 32 eligible logins,
reusing the managed catalog removed all 192 additional metadata pages.
It still took 96 mock provider syncs. Grouping the same authorized
username reads in a single comparison took two syncs. This record covers only
the experiment. On December 23 the grouped read with one selected open became
[a private operation](../design.md#managed-pateat). Other fields still need a
separate fresh request each.

## What was counted

The [scan trials](managed-scan.jsonl) and
[comparison trials](managed-batch.jsonl) used one registered connection, two
protected in-memory SQLite stores, both WASM modules and public synthetic
Bitwarden fixtures. The first search of 129 items required one provider sync,
one SDK open of all 129 items and three metadata pages at offsets 0, 64 and 128.
Registration and that cold search are excluded from the counts below.

| Warm comparison of 32 logins        | Full catalog | Reuse | Batch, separate opens | Batch, one selected open |
| ----------------------------------- | -----------: | ----: | --------------------: | -----------------------: |
| Registered catalog scans            |           64 |    64 |                     0 |                        0 |
| Additional metadata pages           |          192 |     0 |                     0 |                        0 |
| Mock provider syncs                 |           96 |    96 |                     2 |                        2 |
| Internal source confirmations       |   Unmeasured |    96 |                    68 |                       68 |
| SDK snapshot opens                  |           96 |    32 |                    32 |                        1 |
| Username reads                      |           32 |    32 |                    32 |                       32 |
| Comparison messages to the document |            1 |     1 |                     1 |                        1 |
| Usernames in that message           |           32 |    32 |                    32 |                       32 |

- **Full catalog** asks for the entire catalog at each search and use.
  **Reuse** holds one complete catalog in extension memory. Its serial
  comparison receives 64 unchanged replies. Both perform two scans and
  a selected field exchange per username. Each operation polls the provider.
  The comparison trials repeat reuse as the serial control. That run
  additionally counted source confirmations and selected cipher inputs.
- **Both batches** run the existing Pateat eligibility, URI matching and
  policy checks locally against held metadata. Each choice can authorize
  only its own username. The fixture supplies a candidate set drawn from
  URI matches. A synthetic host accepts one ordered plan of 1–32 distinct
  IDs within that set for the same attempt and connection. One variant
  uses the existing exchange separately for each item. The other admits
  the whole verified envelope and opens only the 32 selected encrypted
  items together.
  Both still read 32 usernames and validate 32 logical replies.
- In a completed batch, two authenticated pulls bracket all field reads.
  The second must see the original enrollment, snapshot and content.
  The 68 source confirmations include two per item and four around the
  operation. They check registered state without polling the provider
  and could incur RPC costs. The additional local guard ran 467 times for
  separate opens and 499 times for one selected open. Both batches report
  zero `scans` because only registered catalog scans increment that counter.

## Observed behavior

The scan series has eight cases. Its comparison message receiver is a stub.
Revocation, a changed snapshot, navigation and quarantine during the next
lookup each stopped the serial comparison after one field. No message
reached the receiver in those four cases. The scan counter `cleared` is
vacuously true when no array arrived.

The second series has 109 cases, with nine serial controls and 50 cases
for each batch variant. In the nine shared cases the document outcomes
agreed across all three paths even when the work counts differed. A
synthetic input and observer drove Pateat's recorder and comparison logic.

- Duplicate usernames remained ambiguous. A single ASCII case-insensitive
  match selected the second account. Additional whitespace, an edited
  input or conflicting inputs left the choice unresolved.
- A synthetic catalog projection missing the username field ID retained
  an empty position. A built-in username with a null value stopped the
  whole comparison. At 33 candidates all paths skipped warm reads and sent
  no message.
- All 85 fault cases stopped before the document send. In four late races,
  cancellation or navigation prevented the send after the trusted client
  received both internal replies. In the other 81 cases the client
  received none. Controls included a third eligible ID outside this attempt,
  an unmatched item, excluded fields, wrong account or generation, partial
  work, malformed replies, changed frame or top origin and store revocation.
- Changing a selected or unrelated item after reading the fields left the
  local store confirmation successful. Only the final provider poll saw
  the change. Both variants withheld the entire result. Verifying a changed
  account can require an additional full SDK open.

In the second recording `pulls` counts attempted source pulls and `sync`
counts calls observed by the mock provider. The offline control intercepted
the second pull before it reached the mock, so it recorded two pulls and
one sync. The `batches` counter records attempts, including failures.
The `checks` counter covers the added local guard only. The `hostReplies`
counter measures individual replies passed to the trusted client.
The `cleared` field is null when no document message arrived.

## Limits

The last synchronous guard checks context, cancellation and each store's
active phase and key generation. The provider polls and asynchronous
`control.confirm` calls happen earlier. The guard cannot establish that
content stayed unchanged after those checks. A change and rollback between
polls could go unseen. Messages already sent cannot be recalled. Clearing
arrays cannot guarantee erasure of immutable strings.

A deployed host would still need to authenticate and bind one-use plans
to the attempt and enforce revocation and cancellation across process
boundaries. The harness can inspect both stores synchronously. It has no
real browser, deployed binding or multi-connection comparison. These
counts establish neither latency nor peak memory, network bytes or
production RPC totals.

See the [integration reproduction](../../tests/managed-comparison/README.md)
for pinned sources, input digests, licensing and checks. This independent
record and the two counter files are [MIT](../../LICENSE-MIT.txt).
