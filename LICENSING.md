# Licensing

Copyright (c) 2026 Recludat contributors.

Original independent Recludat code and documentation are available under the
[MIT License](LICENSE-MIT.txt). This includes the standalone
`crates/credential-client` library, the independent MCP server, the
standalone page UI and the generic state, transport protection and binding
code. The MIT grant for earlier versions of Sync remains in place.

The Bitwarden provider in `crates/bw-client`, the Vault application,
the Pateat adapter, the registration and provider integrations in
`enrollment/`, `workers/sync/session.mjs` and their combined programs,
integration tests and associated build instructions are available under the
[GNU General Public License, version 3 only](LICENSE-GPL-3.0.txt).
The current Sync bundle incorporates Pateat's provider client. Distribute
that combined bundle and the complete owner application, including the
browser SDK, under GPL-3.0-only. The independent MCP server does not
import those components. Keep the applicable terms for each artifact
when conveying the static files alongside the server.
The covered programs link the GPLv3 edition of the
[Bitwarden SDK](https://github.com/bitwarden/sdk-internal/tree/f946b437c9c99f1f598d5a22d0596a704538ffc4)
or incorporate
[Pateat code](https://github.com/risu729/pateat/blob/c1097523dc5d04b36970f1e31b221ae510659972/LICENSING.md).
A combination containing the independent client and the GPL-covered adapter is
distributed under GPL-3.0-only.

Third-party works retain their copyright and license notices, including
copyright (c) 2026 Pateat contributors. The reference script exports the
specified Pateat revision and its notices. Cargo.lock pins the Rust source.
The npm SDK used by the reference tests must identify the same SDK revision.
When conveying binaries, provide the matching Corresponding Source, upstream
sources, license notices and [build instructions](README.md) alongside them.
A compiled package alone is insufficient.

This program is distributed without any warranty, including the implied
warranties of merchantability or fitness for a particular purpose.
