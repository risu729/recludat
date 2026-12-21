# Reproduce the managed username comparisons

This optional integration experiment runs the
[recorded cases](../../docs/research/managed-comparison.md) with synthetic
fixtures. It has no deployed entrypoint. The ordinary test suite and production
build keep their own reference pins.

## Check the counts

From the Recludat checkout containing this directory, use Node 26.15.1.
The following check reads both recordings without loading an SDK,
installing anything or running the integrations.

```sh
node tests/managed-comparison/check.mjs
```

## Repeat the measurements

The original environment used Debian 13 x86-64, Node 26.15.1, esbuild 0.28.2 and
bubblewrap 0.12.0. Use Linux with user namespaces, the Debian library layout,
Git, mise, nice, taskset and bubblewrap. Use separate, disposable Git checkouts
of [Recludat](https://github.com/risu729/recludat) and
[Pateat](https://github.com/risu729/pateat) without accounts or secrets. The
[input manifest](inputs.json) identifies both source revisions and the required
SHA-256 digests of the principal source files and lockfiles. The Pateat input is
a commit from
[the catalog session pull request](https://github.com/risu729/pateat/pull/2185)
before the provider package migration. Fetch its history explicitly so a squash
merge or branch deletion does not affect the reproduction.

Prepare the checkouts with the pinned dependencies and WebAssembly build.
Run these commands from the checkout containing this reproduction. The
preparation steps can fetch dependencies. They require no browser profile,
provider account or Cloudflare credential.

```sh
r=/path/to/disposable/recludat
p=/path/to/disposable/pateat
pins=./tests/managed-comparison/inputs.json
git -C "$r" checkout --detach "$(node -p "require('$pins').recludat.revision")"
git -C "$p" fetch origin refs/pull/2185/head
git -C "$p" checkout --detach "$(node -p "require('$pins').pateat.revision")"
(cd "$r" && mise install && mise run packages)
(cd "$p" && mise install && mise run install)
node tests/managed-comparison/run.mjs "$r" "$p"
```

The runner requires clean Git inputs at the recorded revisions and checks
the digests before execution. Rebuild the generated files from the pinned
sources. Git cannot validate ignored build outputs. The runner mounts the
required project directories, generated modules, system libraries, real
Node executable and harness read-only. It uses temporary memory-backed
storage, a cleared environment and a network namespace without external
routes. Each series runs on one CPU at reduced priority. The runner compares
the output byte for byte against the recorded counts and prints only the
result. A mismatch stops the run.

## Integration sources

- [fixtures.mjs](fixtures.mjs) adapts the
  [registered exchange setup](https://github.com/risu729/recludat/blob/d3ca3963af9872d282586293b1eea27c510d73b5/tests/registered.test.mjs)
  to activate two in-memory stores. It shares public encrypted fixtures,
  the independent local SDK oracle and teardown between both series.
- [scan.mjs](scan.mjs) exercises full scans and revision reuse.
  [batch.mjs](batch.mjs) compares the serial control with two variants of
  [the synthetic host](batch-host.mjs). The host temporarily holds the
  complete ordered replies and bounds them to 2 MiB in this experiment.
- [bundle.mjs](bundle.mjs) substitutes a local browser message receiver.
  For the second series only, the bundle exposes the private preparation
  function and adds a hook at the existing comparison send. The serial
  control forwards the original message. The two variants resolve the
  planned reads at that hook. Neither checkout is edited.

## License and attribution

Copyright (c) 2026 Recludat contributors. This directory, including its
integration and registration code, input manifest and build instructions, uses
[GPL-3.0-only](../../LICENSE-GPL-3.0.txt) under the repository's
[licensing scopes](../../LICENSING.md). Modified on 2026-12-21 for this
reproduction. The integration uses Pateat's extension, contracts, provider and
test fixtures, copyright (c) 2026 Pateat contributors. The pinned Pateat source
includes its LICENSING.md and extension third-party notices. The
[Bitwarden SDK](https://github.com/bitwarden/sdk-internal/tree/f946b437c9c99f1f598d5a22d0596a704538ffc4)
is used under its GPLv3 option. The reference JavaScript SDK version is
0.2.0-main.1293. Preserve upstream notices and matching source when conveying
covered builds. This program comes without warranty.
