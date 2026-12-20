# @risu729/recludat-provider

Bitwarden-compatible local login, account synchronization, vault and
credential helpers. Use the root module for local operations. Import
`/browser-sdk` in a trusted extension Worker with a bundler supporting
local WASM asset URLs. The browser SDK handles the initial unlock.

Use a modern runtime with Web Crypto, Temporal, typed-array base64 and
hex methods, URL.parse and iterator helpers. The package tests run on Node 26.

Use a dedicated disposable Worker. Disable console output before initializing
the SDK. Even error logs can contain decrypted input. After loading the
bundled WASM, deny further network access from this Worker. Keep provider
HTTP requests separate. Bound every call and terminate the Worker on timeout
or disposal. Return typed errors only. Never record failures with their inputs.

The separate `/vault` entry initializes the `/wasm` asset with
`initSync({ module })`. It opens a prepared snapshot with existing key
material. Call `free()` when finished. Never distribute account secrets,
snapshots, keys or decrypted values to untrusted callers.

`/metadata`, `/webauthn` and `/field-evidence` expose narrow helpers for
interpreting a catalog and validating requests. Keep the SDK and key
handling outside managed consumers. The caller owns site permissions,
account selection, user interface and authentication of the transport.

GPL-3.0-only. See NOTICE.md and the
[corresponding source](https://github.com/risu729/recludat) for license
information and build instructions.
