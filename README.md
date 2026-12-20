# Recludat

Recludat gives a trusted, managed browser access to a connected vault while
keeping the master password in the owner's enrollment browser. Two private
Workers separate synchronization from decryption. A third Worker provides
an owner enrollment page for Bitwarden cloud and three read-only MCP tools
behind separate Cloudflare Access applications. The local
[Pateat](https://github.com/risu729/pateat) backend remains independent.

Use `search_items`, `get_item` and `list_folders` only with an authorized
connection. There is no password retrieval or write tool. Current numeric
TOTP codes are opt-in. Visible text, identity details and URL queries may
contain private data. Enrollment requires the owner on a trusted browser
outside AI control. The master password stays on that device. Sync relays
the derived verifier and one-time codes during sign-in.

- [Registration, disclosure policy and recovery](docs/management.md)
- [Trust boundaries and current decisions](docs/design.md)
- [Test results, limitations and earlier experiments](docs/research/README.md)
- [License scopes and source obligations](LICENSING.md)

## Build and test

On Linux, install [mise](https://mise.jdx.dev/), Git, tar and OpenSSL. The
HTTPS test creates an ephemeral local test certificate. The Vaultwarden
test also needs a local Docker daemon. Run these commands at the repository
root.

```sh
mise install
mise run browser:install
mise run build
mise run test
mise run check:output
mise run check
```

`mise run ci` runs the checks, tests and output validation together.
`mise run fix` applies formatter and linter fixes. Tool versions and the
Rust target are in [mise.toml](mise.toml). Bun installs the locked JavaScript
dependencies. Cargo builds both crates for `wasm32-unknown-unknown` in
release mode. The pinned wasm-bindgen CLI produces the web glue.
[Source extraction](scripts/reference.mjs) fetches a fixed Pateat commit and
checks that the npm reference and the Rust SDK have the same source revision.
An existing local Git checkout with that commit can be supplied as
`PATEAT_ROOT`. Only the committed sources are exported.

The standalone browser client is `.build/connection.mjs` and
`.build/credential_client_bg.wasm`. The trusted host calls
`initSync({ module })` with the compiled module and injects its authenticated
exchange function into `createClient`. The client checks response identity,
limits, pagination and generation. It has no built-in destination.

The separate `.build/pateat.mjs` bundle includes Pateat's managed adapter.
Keep `.build/regex-worker.mjs` and the client WASM beside it. It expects a
trusted extension host and packaged WASM permission. A temporary MV3 page
exercises this boundary in Chromium. Use `mise run browser:install --with-deps`
on Linux when browser system libraries are missing.

The [owner browser](enrollment/page/index.html) uses the
[registration client](enrollment/registration.mjs) and the pinned SDK in
an isolated Worker. Its static files are assembled under
`workers/mcp/public/enroll`. There is no implicit provider account, login,
public route or automatic registration.

[Vault](workers/vault/cloudflare.config.ts),
[Sync](workers/sync/cloudflare.config.ts) and
[MCP](workers/mcp/cloudflare.config.ts) build under
`workers/*/.cloudflare/output`. Tests load the actual output into Miniflare.
A separate Vaultwarden test uses an ephemeral container with no external
network or host ports. No provider or Cloudflare credential is needed for
these tests or the deployment dry runs.

## Deployment

Pull requests validate all three builds and run CodeQL. The
[CI workflow](.github/workflows/ci.yml) can publish only the current
protected main head through the production environment. It rebuilds
without a shared tool cache and deploys Vault, Sync and MCP in that order.
Prepare the [protected deployment](docs/management.md#deployment-and-recovery)
before enabling the release. Production uploads require secret bindings already
installed on each Worker. The shared action verifies each version at full
traffic and leaves hostnames and triggers unchanged. Preserve compatibility
between adjacent versions. Verify each deployment after an interrupted
release.

## License

Independent original code is [MIT](LICENSE-MIT.txt). The combined Sync build,
provider, Vault, owner unlock integration, Pateat integration and combinations
that include the GPL components are [GPL-3.0-only](LICENSE-GPL-3.0.txt). See
[Licensing](LICENSING.md) before redistributing source or binaries.
