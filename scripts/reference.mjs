import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, rmSync } from "node:fs";
import { resolve } from "node:path";

// Export committed public source files only. Never run setup or read local changes
// from the comparison checkout, even if it moves to a different revision.
export const pateat = "c1097523dc5d04b36970f1e31b221ae510659972";
const sdk = "f946b437c9c99f1f598d5a22d0596a704538ffc4";
const root = resolve(process.env.PATEAT_ROOT ?? ".build/pateat.git");
if (!process.env.PATEAT_ROOT) {
  mkdirSync(".build", { recursive: true });
  if (!existsSync(root)) execFileSync("git", ["init", "--bare", "--quiet", root]);
  if (!existsSync(`${root}/refs/pins/${pateat}`)) {
    execFileSync("git", [
      "-C",
      root,
      "fetch",
      "--no-tags",
      "--depth=1",
      "https://github.com/risu729/pateat.git",
      `${pateat}:refs/pins/${pateat}`,
    ]);
  }
}
const sdkVersion = readFileSync("node_modules/@bitwarden/sdk-internal/VERSION", "utf8").trim();
if (sdkVersion !== sdk || !readFileSync("Cargo.lock", "utf8").includes(`rev=${sdk}#${sdk}`)) {
  throw new Error("The two provider SDK revisions must agree");
}
const paths = [
  "packages/bitwarden/src",
  "packages/contracts/src",
  "apps/extension/src/crypto",
  "apps/extension/src/connections/field-evidence.ts",
  "apps/extension/src/passkeys",
  "apps/extension/src/vault",
  "LICENSING.md",
  "LICENSE-GPL-3.0.txt",
];
const archive = execFileSync("git", ["-C", root, "archive", pateat, "--", ...paths], {
  maxBuffer: 32 * 1024 * 1024,
});
rmSync(".reference", { force: true, recursive: true });
mkdirSync(".reference", { recursive: true });
execFileSync("tar", ["-xf", "-", "-C", ".reference"], { input: archive });
