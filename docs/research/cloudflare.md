# Cloudflare integration test on December 20, 2026

All six steps passed in one hosted run. The unconfigured deployment refused
requests. Temporary copies using synthetic data served a complete 1,024-item
catalog in 16 pages and returned a field from the last item. This test
exercised the private Worker boundary. It had no owner session, live
provider, durable publication service or production Pateat transport.

## What ran

The
[first deployment](https://github.com/risu729/recludat/actions/runs/50637834472)
built
[the tested revision](https://github.com/risu729/recludat/tree/8b42c4415949c956a44bedced03027ed4284a72c)
with compatibility date `2026-12-17`. The deployment API reported one active
version at 100% on each Worker. Both had workers.dev and version previews
disabled, no custom domains and no scheduled triggers.

1. Invoke both production default handlers over service bindings. Each
   returned an empty HTTP 404. With a synthetic connection ID, Vault's
   `SyncIngress.begin` and Sync's `Refresh.refresh` both returned false.
   Production only had Sync's `INGEST` binding to Vault's `SyncIngress`.
   The check did not call `Pateat.exchange` on the production Worker.
2. For the remaining cases copy the deployed JavaScript and WASM modules
   into two private test Workers. Read back the modules and compare names,
   content types and bytes. Point the copy of Sync at the copy of Vault.
   Attach `SOURCE` and `CONTROL` from a third private Worker. A fourth
   Worker runs the checks across these bindings from one manually started
   Workflow. Each step has a 60-second timeout and no retries.
3. Prepare synthetic encrypted records with the
   [Pateat comparison](../../tests/setup.mjs) and
   [snapshot setup](../../tests/managed.mjs). Assign distinct connection
   IDs before calculating the expected envelope digests. The fixture
   checks each publication against its prepared input. Its stateless `current`
   reconstructs the prepared envelope independently of the commit outcome.
   This does not test durable publication, restart or concurrent updates.

## Single-run observations

The Workflow ran from 14:41:55.221 to 14:41:58.376 UTC. Values below are
elapsed milliseconds from the checking Worker, including binding calls.
They exclude local fixture preparation and include reconstruction and
serialization of the synthetic envelope in the hosted fixture.
Publication measures the refresh call,
listing covers sequential catalog requests including reply checks, and
field time covers one password read on the final item. The later code
and stale-request checks are outside the field measurement.

| Case | Items | Encrypted bytes | Publish (ms) | Pages | List (ms) | Field (ms) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Passkey | 1 | 6,240 | 110 | 1 | 11 | — |
| Ordered pages | 129 | 274,620 | 56 | 3 | 99 | 18 |
| Confirmation refused | 1 | 4,668 | 9 | denied | — | — |
| Changed envelope | 1 | 4,668 | 6 (rejected) | — | — | — |
| Larger catalog | 1,024 | 2,162,175 | 237 | 16 | 549 | 29 |

The table gives prepared sizes. The negative envelope case appended one
space after computing the digest. Publication was rejected. With the fixture
configured to refuse confirmation, publication succeeded and the first
catalog request returned no page.

- Use the `uri-passkey` fixture with user activation false. Verify the
  credential and user handle, origin, challenge, RP ID hash, flags and
  counter. Verify the signature with the fixture's public key using
  Web Crypto. A changed signed message failed verification. An unrelated
  origin received no assertion.
- Repeat `uri-totp` with [distinct item IDs](../../tests/fixtures.mjs).
  Check every response ID, account, generation, offset, item order and
  page length. Compare the returned password privately with the local
  expectation. Check the six-digit format of the current code. This step
  did not compare the code with a second clock.
- For the passkey and both complete catalogs, a field request with a
  nonmatching snapshot ID received no result. The report contains only
  measurements and outcomes.

These are single wall-clock samples. They do not measure CPU time, memory,
cold-start frequency, concurrent load or a service-level objective. Different
inputs, clocks and execution paths preclude a speedup claim against the
[paired local trials](catalog.md). The
[local Worker tests](https://github.com/risu729/recludat/blob/ffec19d78ee66af8745e0c1f2b6ff041c5ef88d7/tests/workers.test.mjs)
exercise the same modules in test bundles without a Cloudflare account.

The instance, Workflow and all four test Workers were deleted. Individual
lookups and the final inventory confirmed their absence. The two original
Workers retained their versions, bindings, traffic and access settings.
