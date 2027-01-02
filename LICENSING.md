# Licensing

Copyright (c) 2026 Recludat contributors.

Original independent Recludat code and documentation are available under the
[MIT License](LICENSE-MIT.txt). This includes the standalone
`crates/credential-client` library, its [npm client](packages/client), the wire
shapes in `crates/wire-types`, the rules for values in `crates/recludat-core`,
the MCP tools in `workers/mcp`, the standalone page UI and the generic state,
protection and caller code. The MIT grant for earlier versions of Sync remains
in place.

The [npm provider](packages/provider) including the code migrated from
Pateat, the Bitwarden provider in `crates/bw-client`, the application in
`workers/vault` and `workers/recludat`,
the Pateat adapter, the registration and provider integrations in
`enrollment/`, `workers/vault/enrollment.mjs` and their combined programs,
integration tests and associated build instructions are available under the
[GNU General Public License, version 3 only](LICENSE-GPL-3.0.txt).
The Worker `recludat` is one bundle with the provider code of this repository.
Distribute it and the complete owner application, including the browser SDK,
under GPL-3.0-only. This includes the MCP tools and the router in it, whose own
sources stay under MIT.
The covered programs link the GPLv3 edition of the
[Bitwarden SDK](https://github.com/bitwarden/sdk-internal), at the revision in
[Cargo.toml](Cargo.toml), or incorporate
[Pateat code](https://github.com/risu729/pateat/blob/c1097523dc5d04b36970f1e31b221ae510659972/LICENSING.md).
A combination containing the independent client and the GPL-covered adapter is
distributed under GPL-3.0-only.

Third-party works retain their copyright and license notices, including
copyright (c) 2026 Pateat contributors. The reference script exports the
specified Pateat revision and its notices for comparison. The
[provider migration](https://github.com/risu729/pateat/tree/110562ba3698d0ff726ab99efdc4b6c793b2186e/packages/bitwarden)
includes modifications made on 2026-12-20 for standalone distribution. Each
published package includes its license and notices linking to the matching
source archive. [cargo-about](https://github.com/EmbarkStudios/cargo-about)
lists the Rust components for them and refuses a license that
[about.toml](about.toml) does not accept. Keep each release tag and source
archive available for as long as its binaries are offered. Cargo.lock pins the
Rust source. The npm SDK the provider and its tests use must identify the same
SDK revision. The pinned Pateat comparison source loads its own tested release,
[SDK f946b43](https://github.com/bitwarden/sdk-internal/tree/f946b437c9c99f1f598d5a22d0596a704538ffc4),
as `@bitwarden/sdk-internal-reference`, also under the GPLv3 option.
When conveying binaries, provide the matching Corresponding Source, upstream
sources, license notices and [build instructions](README.md) alongside them.
A compiled package alone is insufficient.

This program is distributed without any warranty, including the implied
warranties of merchantability or fitness for a particular purpose.
