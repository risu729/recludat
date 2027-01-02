# Recludat

Recludat gives a trusted, managed browser access to a connected vault while
keeping the master password in the owner's enrollment browser. Two private
Workers separate synchronization from decryption. A third Worker provides an
owner enrollment page for Bitwarden cloud or the owner's
[Vaultwarden server](docs/management.md#a-vaultwarden-server) and MCP tools
behind separate Cloudflare Access applications. The local
[Pateat](https://github.com/risu729/pateat) backend remains independent.

Use the tools only with an authorized connection. `search_items`, `get_item` and
`list_folders` read. Other tools each make one change. They create a login with
a generated password, a secure note or a folder, rename a folder, delete an
empty folder, append a field, whose hidden value can be generated, and mark one
item as a favorite, move, archive or trash it, or undo that. Four others set or
restore the values and URIs of one item. Recludat keeps each replaced item and
folder name, encrypted, for one year, and `list_item_history` lists them. For
the same time it keeps a record of each change without names or values, which
`list_changes` lists. No tool retrieves a password or deletes an item
permanently. Current numeric TOTP codes are opt-in. Visible text, identity
details and URL queries may contain private data. Enrollment requires the owner
on a trusted browser outside AI control. The master password stays on that
device. Sync relays the derived verifier and one-time codes during sign-in.

- [Registration, disclosure policy and recovery](docs/management.md)
- [Trust boundaries and current decisions](docs/design.md)
- [Logs, and what they never hold](docs/logs.md)
- [Test results, limitations and earlier experiments](docs/research/README.md)
- [License scopes and source obligations](LICENSING.md)

## npm packages

| Package                                         | Purpose                                                                         | License      |
| ----------------------------------------------- | ------------------------------------------------------------------------------- | ------------ |
| [@risu729/recludat-client](packages/client)     | Managed host exchange and wire validation with standalone WASM                  | MIT          |
| [@risu729/recludat-provider](packages/provider) | Local provider, browser SDK adapter, Vault WASM and shared interpretation rules | GPL-3.0-only |

Use the same released version for both packages. Consumers select their own
entry points. No managed browser needs an SDK, a provider login or a key to
decrypt the vault. The [release procedure](docs/npm-release.md) covers the
one-time npm setup, automatic versioning, provenance and recovery.

## Build and test

On Linux, install [mise](https://mise.jdx.dev/), Git, tar and OpenSSL. The
HTTPS test creates an ephemeral local test certificate. The Vaultwarden
test also needs a local Docker daemon. Run these commands at the repository
root.

```sh
mise install
mise run browser:install
mise run packages
mise run build
mise run test
mise run check:output
mise run check
```

`mise run ci` runs the checks, tests and output validation together.
`mise run fix` applies formatter and linter fixes. Tool versions and the
Rust target are in [mise.toml](mise.toml). Bun installs the locked JavaScript
dependencies. Cargo builds both crates for `wasm32-unknown-unknown` in
release mode. The pinned wasm-bindgen CLI produces the web glue, and the pinned
`wasm-opt` from Binaryen makes both modules smaller.
The [package build](scripts/packages.mjs) checks that the npm and Rust SDKs
use the same source revision. It generates the ESM, declarations, WASM and
notices for each package. Production builds and npm releases are independent
of the Pateat checkout.

Only compatibility tests use [source extraction](scripts/reference.mjs).
They fetch a fixed Pateat commit or use an existing Git checkout containing
that commit if supplied as `PATEAT_ROOT`. Only committed sources are exported.
That source loads `@bitwarden/sdk-internal-reference`, the SDK release it
was tested with, so a provider SDK update does not change the comparison.

The standalone browser client is `.build/connection.mjs` and
`.build/credential_client_bg.wasm`. The trusted host calls
`initSync({ module })` with the compiled module and injects its authenticated
exchange function into `createClient`. The client checks response identity,
limits, pagination and generation. It has no built-in destination.

The test-only `.build/pateat.mjs` bundle includes the pinned managed adapter.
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

Pull requests validate all three builds and run CodeQL. They reuse the Rust
dependencies that a check on main compiled. A release compiles everything
itself. The [CI workflow](.github/workflows/ci.yml) can publish only the current
protected main head through the production environment. It rebuilds without a
shared tool cache, checks all three Workers and deploys Vault, Sync and MCP in
that order. It verifies the release IDs, bindings and active traffic after each
stage. Prepare the
[protected deployment](docs/management.md#deployment-and-recovery) before
enabling the release. Vault and Sync need their secret bindings installed
beforehand. Every MCP release sends its own from the production environment. The
shared action verifies each version at full traffic. The owner's infrastructure
repository manages the hostname, and no release changes it. Preserve
compatibility between adjacent versions. Verify each deployment after an
interrupted release.

## License

Independent original code is [MIT](LICENSE-MIT.txt). The combined Sync build,
provider, Vault, owner unlock integration, Pateat integration and combinations
that include the GPL components are [GPL-3.0-only](LICENSE-GPL-3.0.txt). See
[Licensing](LICENSING.md) before redistributing source or binaries.
