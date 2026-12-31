import { thirdPartyNotices } from "./notices.mjs";
import { build } from "esbuild";
import { execFileSync } from "node:child_process";
import { copyFileSync, readFileSync, rmSync, writeFileSync } from "node:fs";

const dependency = "@bitwarden/sdk-internal";
const manifest = (path) => JSON.parse(readFileSync(path + "/package.json", "utf8"));
const version = manifest("packages/provider").dependencies[dependency];
const installed = ["node_modules/", "packages/provider/node_modules/"].map(
  (dir) => dir + dependency,
);
// The npm package names the revision it was built from.
const revision = (dir) => readFileSync(dir + "/VERSION", "utf8").trim();
const sdk = revision(installed[0]);
const crates = [
  ...readFileSync("Cargo.lock", "utf8").matchAll(/sdk-internal\.git\?rev=(\w+)#/g),
].map(([, rev]) => rev);
if (
  version !== manifest(".").devDependencies[dependency] ||
  installed.some((dir) => manifest(dir).version !== version || revision(dir) !== sdk) ||
  crates.length === 0 ||
  crates.some((rev) => rev !== sdk)
) {
  throw new Error("The two provider SDK revisions must agree");
}

for (const [part, entry, wasm, license] of [
  ["client", "index", "credential_client", "MIT"],
  ["provider", "vault", "bw_client", "GPL-3.0"],
]) {
  const root = `packages/${part}`;
  rmSync(`${root}/dist`, { recursive: true, force: true });
  execFileSync("tsc", ["-p", `${root}/tsconfig.build.json`], { stdio: "inherit" });
  // Inline just the generated JS bindings. Ship the WASM separately for
  // compile-time Worker imports and local extension asset URLs.
  await build({
    entryPoints: [`${root}/src/${entry}.ts`],
    outfile: `${root}/dist/${entry}.js`,
    platform: "neutral",
    target: "es2022",
    format: "esm",
    bundle: true,
    legalComments: "inline",
  });
  copyFileSync(`.build/${wasm}_bg.wasm`, `${root}/dist/${wasm}_bg.wasm`);
  copyFileSync(`LICENSE-${license}.txt`, `${root}/LICENSE`);
  const credits =
    part === "provider"
      ? `
Includes code adapted on 2026-12-20 from Pateat, copyright (c) 2026
Pateat contributors. See the [original provider](https://github.com/risu729/pateat/tree/110562ba3698d0ff726ab99efdc4b6c793b2186e/packages/bitwarden)
and [WebAuthn and field helpers](https://github.com/risu729/pateat/tree/c1097523dc5d04b36970f1e31b221ae510659972/apps/extension/src).
The [Bitwarden SDK](https://github.com/bitwarden/sdk-internal/tree/${sdk})
is used under its GPL option. For the browser SDK, see
[upstream build instructions](https://github.com/bitwarden/sdk-internal/tree/${sdk}/crates/bitwarden-wasm-internal)
and use the open-source build.
`
      : "";
  writeFileSync(
    `${root}/NOTICE.md`,
    `# Recludat

Copyright (c) 2026 Recludat contributors. See LICENSE.
${credits}
Download the [matching source and build instructions](https://github.com/risu729/recludat/archive/refs/tags/v0.0.0-development.tar.gz).
Run \`mise install\` and
\`mise run packages\` from its root. Cargo.lock and bun.lock identify the
corresponding third-party sources. Their original licenses still apply.

${thirdPartyNotices(wasm.replace("_", "-"))}
`,
  );
}
