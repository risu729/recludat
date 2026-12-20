# Recludat

Recludat gives a trusted, managed browser access to a connected vault while
keeping the master password in the owner's enrollment browser. The first
implementation compares the local [Pateat](https://github.com/risu729/pateat)
backend with a managed client on synthetic data. Two private Workers separate
synchronization from decryption. Neither has an HTTP entrypoint for users.

The production builds have no live source or enrollment authority attached.
They refuse credential operations. The installed extension still uses local
connections. A dedicated Recludat MCP for management is a design goal.
No real account or public credential API is enabled here.

- [Trust boundaries and current decisions](docs/design.md)
- [Test results, limitations and earlier experiments](docs/research/README.md)
- [License scopes and source obligations](LICENSING.md)

## Build and test

On Linux, install [mise](https://mise.jdx.dev/), Git and tar. The Vaultwarden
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

The separate [owner unlock module](enrollment/owner.mjs) runs only in the
isolated enrollment test. A trusted host supplies the pinned SDK module and
an independently authenticated grant. The disposable browser Worker receives
the synthetic password and returns only the verified enrollment material to
that host. The test substitutes an in-memory receiver. There is no public
enrollment page or live key storage.

The [Vault](workers/vault/cloudflare.config.ts) and
[Sync](workers/sync/cloudflare.config.ts) configurations build under
`workers/*/.cloudflare/output`. The tests load that output into Miniflare
with synthetic bindings. The separate Vaultwarden test uses an ephemeral
container with no external network or host ports. No provider or Cloudflare
credential is needed to build, test or validate either Worker.

## Deployment

Pull requests check both builds and run CodeQL. The
[CI workflow](.github/workflows/ci.yml) can publish only a protected main head
through the production environment. It rebuilds without a shared tool cache,
validates the output and deploys Vault before Sync. The shared deploy action
verifies each version. It never adds a route, preview URL or public subdomain.
The two version switches are sequential. Preserve compatibility between adjacent
versions and verify both deployments after an interrupted release.

## License

Independent original code is [MIT](LICENSE-MIT.txt). The provider, Vault, owner
unlock integration, Pateat integration and combinations that include the GPL
components are [GPL-3.0-only](LICENSE-GPL-3.0.txt). See
[Licensing](LICENSING.md) before redistributing source or binaries.
