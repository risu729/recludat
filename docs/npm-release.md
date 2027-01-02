# Publishing the Recludat packages

[Release](../.github/workflows/release.yml) publishes `@risu729/recludat-client`
and `@risu729/recludat-provider` at the same stable version. Use the
[GitHub Release](https://github.com/risu729/recludat/releases) as the completion
signal. Pin both packages to that exact version. A Git tag or a package's
`latest` can become visible before the pair is complete.

## Register both names once

Merge the release workflow first. Until there is a version tag, a 404 from
npm for either name produces a setup notice in the Actions summary and
leaves Git and npm unchanged. Other registry failures stop the run.

The [npm staging guide](https://docs.npmjs.com/staged-publishing/) requires
Node 22.14 or later and npm 11.15 or later. An npm maintainer can create a
missing package by staging a minimal manifest from their own workstation.
This makes the package name and npm's `0.0.0-stage` placeholder public.
The staged manifest stays pending. Skip any name already under your control
and investigate unexpected ownership before proceeding.

Use the official registry and complete the browser sign-in locally. Keep
the resulting npm session on the maintainer's workstation. These commands
reserve both names when neither exists.

```bash
npm login --auth-type=web --registry=https://registry.npmjs.org/
(
  set -eu
  cd "$(mktemp -d)"
  for part in client provider; do
    mkdir "$part"
    printf '{"name":"@risu729/recludat-%s","version":"0.0.0-bootstrap.0"}\n' \
      "$part" > "$part/package.json"
    npm stage publish "./$part" --access public --tag bootstrap \
      --ignore-scripts --registry=https://registry.npmjs.org/
  done
)
```

Open the **Settings** for
[client](https://www.npmjs.com/package/@risu729/recludat-client/access)
and [provider](https://www.npmjs.com/package/@risu729/recludat-provider/access).
Add a
[GitHub Actions trusted publisher](https://docs.npmjs.com/trusted-publishers/)
to each package.

| Field | Value |
| --- | --- |
| Organization or user | `risu729` |
| Repository | `recludat` |
| Workflow filename | `release.yml` |
| Environment | `production` |
| Allowed actions | Enable `npm publish`. Leave `npm dist-tag` off. |

The [npm trust CLI](https://docs.npmjs.com/cli/v11/commands/npm-trust/)
can also register both publishers from the same authenticated workstation.
Use either the settings page or these commands.

```bash
npm trust github @risu729/recludat-client --repo=risu729/recludat \
  --file=release.yml --env=production --allow-publish
npm trust github @risu729/recludat-provider --repo=risu729/recludat \
  --file=release.yml --env=production --allow-publish
```

npm documents automatic staging permission for configurations created after
September 3, 2026. These commands request direct publication. The workflow
never stages packages or runs `npm dist-tag`.

The first successful publish must occur within two days of creating each
configuration. Recreate an expired configuration. With both publishers ready, go
to
[Actions → Release](https://github.com/risu729/recludat/actions/workflows/release.yml)
and **re-run all jobs** for the latest main commit. The next main push can also
start publication. Only pushes to main and retries of those runs qualify.

npm
[permits a different version](https://docs.npmjs.com/cli/v11/commands/npm-stage/)
to publish while the bootstrap version is pending. After verifying both
packages, **reject** the two `0.0.0-bootstrap.0` entries in Staged Packages with
two-factor authentication. Never approve those entries.

## Build and inspect the exact archives

Use the repository's pinned tools. The helper copies only the files to
distribute into a temporary directory, assigns the requested stable version,
links the source archive for that tag in both notices, normalizes file modes and
checks the package exports. It leaves the working tree versions unchanged.
Supply the expected version for your local Pateat test.

```bash
mise run packages
mise exec -- node --input-type=module <<'JS'
import { packPair } from "./scripts/release.mjs";
console.log(packPair(process.cwd(), "1.0.0"));
JS
mise exec -- node --test tests/packages.test.mjs tests/release.test.mjs
```

The output lists each tarball path and SHA-512 integrity value. Use those
local tarballs for consumer checks. Remove the temporary output when done.

## Automatic publication and recovery

The workflow calls CI and CodeQL and releases only after both pass. Releases run
one at a time. One job builds and tests both packages on a GitHub-hosted
runner without a cache, and the release job publishes exactly these files. It
uses the `production` environment and has `contents: write` for the tag, Git
notes and GitHub Release, and `id-token: write` for npm trusted publishing and
provenance. It uses no npm secret or Cloudflare credential.

[semantic-release](../.releaserc.json) derives a single version from the
commits since the previous release. The first release is `1.0.0`.
Thereafter, use `fix:` or `perf:` for patches, `feat:` for minor releases,
and a breaking change footer or `!` for major releases. Changes limited to
ordinary `docs:`, `test:` or `chore:` commits do not trigger publication.

1. The [release plugin](../scripts/release.mjs) packs both archives and
   checks both npm records before semantic-release creates the version tag.
   After bootstrap, a missing registration or failed lookup stops the run.
2. The tag identifies the source commit for recovery. npm accepts one
   package at a time. A failed second publish can leave a partial release.
   Version listings, tarballs and attestations can appear minutes apart.
   After publishing, retry only a missing version in a registered package
   or an HTTP 404 for its tarball or attestations. Check both packages
   after each 30-second wait, up to 20 waits. Never repeat a publish in
   this loop. For each package, check the exact tarball URL and bytes, then
   request npm's fixed attestation path for that package and version without
   credentials or redirects. A 200 response establishes availability only.
   Once both packages are ready, verify signatures and provenance with
   `npm audit signatures` before creating the GitHub Release. Unexpected
   metadata, conflicting bytes, other HTTP errors and verification failures
   stop the run.
3. On interruption, check the tag and the original run. Fix any missing trusted
   publisher or transient outage and **re-run the original Release workflow**.
   The [runner](../scripts/release-run.mjs) blocks later releases while a tag is
   unfinished. Recovery requires a retry, a lightweight tag on the push commit
   and the matching default-channel Git note from semantic-release. The note
   protects against stray tags. Anyone able to write both tags and notes remains
   trusted. A retry of the job takes the same files, and one of all jobs builds
   the same commit again. The files are kept for 30 days. A retry checks npm
   integrity and `latest`, and verifies registry signatures and signed npm
   provenance with `npm audit signatures`. The certificate must identify this
   repository's main release workflow. The statement must match the archive,
   repository, workflow, main ref, builder and commit. Only missing packages are
   published. Recovery uses GitHub-generated notes for the existing tag. Re-run
   a blocked newer main push afterwards.
4. The tag and Git note are separate pushes. A failure between them needs
   maintainer review before retrying. Also review a missing original run or
   any mismatch in bytes, signatures or provenance.
   Preserve the tag and immutable npm versions. Never move the tag, bypass
   OIDC, approve a bootstrap manifest or unpublish a partial release to
   reuse a version.
