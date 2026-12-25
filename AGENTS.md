# Working on Recludat

Use English for repository artifacts and for all text that Recludat shows, such
as pages, errors and tool descriptions. Read the [architecture](docs/design.md)
and [verification record](docs/research/README.md) before changing a trust
boundary. Record changes to the decisions and remaining release conditions in
the same pull request. Keep public records free of private operational details.

Use a clean checkout, `mise install`, `mise run fix`, `mise run check` and
the tests in the [README](README.md). Commit through the installed hook.
Verify both bundles and the pinned local Pateat comparison when changing
the protocol. Keep the provider SDK out of the standalone client and Sync.
Follow the [license scopes](LICENSING.md) and retain the reference pins.

Use synthetic fixtures only. Keep master passwords, real accounts, tokens,
decrypted vault data and trace payloads out of logs, issues and artifacts.
Sync and Vault have no public ingress. MCP is the only HTTPS Worker.
Keep separate owner and MCP audiences, protect all static files, and never
expose owner operations as tools.
Deployment is restricted to main through the production environment.
Review any new credential, resource, external
endpoint or permission with the owner before enabling it.
