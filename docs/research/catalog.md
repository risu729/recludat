# Catalog and field measurements on December 20, 2026

## Question

How much time does a full listing take when Vault verifies every encrypted
item at publication and opens only the requested page during use? The
[provider](../../workers/provider.mjs) still admits the entire encrypted
envelope on every request. The [entrypoint](../../workers/vault/operations.mjs)
checks its digest and the caller's generation and confirms the result with
the authority before releasing it. Vault holds no decrypted cache across
requests.

## Method

Linux x86-64, four CPU quota, Node 26.15.1. With the
[pinned local build](../../README.md#build-and-test), run
`mise run wasm ::: reference` and then `mise exec -- node scripts/measure.mjs`.
Each [sample](../../tests/measure.mjs) runs in a fresh process with the local
Pateat reference, both WASM modules and an in-memory test authority. The same
encrypted synthetic login from `uri-totp` was repeated with distinct IDs. This
deliberately fixes the item shape. The snapshots were 274,603 and 2,162,158
bytes. Pages held up to 64 items each, yielding three or sixteen requests. The
largest replies were 42,927 and 42,929 bytes respectively.

After local fixture setup, measure publication, one complete listing and
one read of the last login's password. Verify the returned value privately,
revoke and confirm that reading again fails. Use elapsed wall time rounded
to milliseconds. Record maximum resident set size (RSS) for the whole Node
process in KiB after the refusal. All twenty samples passed.

Five paired trials ran the two versions in alternating order, starting with the
[full reopening implementation](https://github.com/risu729/recludat/blob/ffcc684702f42a921193e95e71046622350dff5f/workers/vault/operations.mjs)
in the first pair. The command above measures the checked-out implementation.
For the baseline, use the same measurement harness with the earlier `workers/`
sources and rebuild. The input and provider SDK versions were identical. The
harness records successful page and field calls and never prints the values.

To repeat both versions from the
[original pull request](https://github.com/risu729/recludat/pull/1), use a
disposable checkout. Fetch the pull request history to get the baseline even
after squash merge. Run the second measurement in a separate checkout with those
four Worker sources restored. The measured functions execute in Node with the
test authority. A later change applied the same UTF-8 limit in Sync.

```sh
git fetch --no-tags origin refs/pull/1/head
git restore --source=ffcc684702f42a921193e95e71046622350dff5f -- workers/
mise run wasm ::: reference
mise exec -- node scripts/measure.mjs
```

## Results

Values in the next table are medians of five samples.

| Items | Records sent to the provider per read | Publish (ms) | List (ms) | Field (ms) | RSS (KiB) |
| ---: | --- | ---: | ---: | ---: | ---: |
| 129 | All | 78 | 192 | 31 | 139,764 |
| 129 | Selected | 70 | 146 | 16 | 139,624 |
| 1,024 | All | 441 | 4,860 | 217 | 275,892 |
| 1,024 | Selected | 480 | 2,288 | 98 | 285,820 |

Individual observations in pair order follow.

| Items | Records | Publish (ms) | List (ms) | Field (ms) | RSS (KiB) |
| ---: | --- | --- | --- | --- | --- |
| 129 | All | 119, 75, 106, 59, 78 | 272, 169, 290, 184, 192 | 71, 29, 29, 40, 31 | 139732, 139764, 140672, 139744, 140568 |
| 129 | Selected | 76, 65, 80, 70, 56 | 151, 124, 187, 146, 123 | 16, 16, 17, 17, 16 | 139624, 139640, 136084, 136336, 141672 |
| 1024 | All | 390, 475, 695, 381, 441 | 3942, 4860, 4933, 4214, 5474 | 207, 217, 231, 211, 237 | 277720, 273736, 273304, 275892, 276424 |
| 1024 | Selected | 488, 454, 480, 370, 605 | 2185, 2178, 3146, 2288, 3012 | 87, 94, 98, 115, 98 | 285820, 284468, 285996, 282756, 286436 |

The median time to list 1,024 items fell from 4,860 ms to 2,288 ms (53%). The
process RSS median increased by 9,928 KiB. Publication remained a full check.
The [regression test](../../tests/pagination.test.mjs) observes the actual
records submitted to the SDK for a 129-item snapshot. It also changes a valid ID
outside the first page and checks that both the first page and a field in it are
refused. The
[Workers test](https://github.com/risu729/recludat/blob/ffec19d78ee66af8745e0c1f2b6ff041c5ef88d7/tests/workers.test.mjs)
uses bundles of the same modules with the comparison entrypoints, and named
service bindings, for the same page sizes.

These measurements exclude network and storage latency. The process loads
the synthetic test tools as well as the SDK. Its RSS cannot predict the
memory or CPU consumption of a deployed Worker. The 10,000-item and 16 MiB
admission limits are ceilings. Realistic mixes, parallel reads, isolated
Worker memory, failure under load and the cost of verifying the entire
envelope per request still need measurement before production enrollment.
