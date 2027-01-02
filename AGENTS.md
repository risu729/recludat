# Working on Recludat

Use English for repository artifacts and for all text that Recludat shows, such
as pages, errors and tool descriptions. Read the [architecture](docs/design.md)
and [verification record](docs/research/README.md) before changing a trust
boundary. Record changes to the decisions and remaining release conditions in
the same pull request. Keep public records free of private operational details.

Use a clean checkout, `mise install`, `mise run fix`, `mise run check` and the
tests in the [README](README.md). Commit through the installed hook. Verify the
bundles and the pinned local Pateat comparison when changing the protocol. Keep
the browser SDK out of the standalone client and the Worker. Follow the
[license scopes](LICENSING.md) and retain the reference pins.

Use synthetic fixtures only. Keep master passwords, real accounts, tokens,
decrypted vault data and trace payloads out of logs, issues and artifacts. The
Durable Object authenticates every caller itself. Every public method takes the
proof, and helpers are `#private`. Keep separate owner and MCP audiences,
protect all static files, and never expose owner operations as tools. Deployment
is restricted to main through the production environment. Review any new
credential, resource, external endpoint or permission with the owner before
enabling it.
