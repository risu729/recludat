import { execFileSync } from "node:child_process";
import { readdirSync, writeFileSync } from "node:fs";
import { availableParallelism } from "node:os";
import { compareBundle } from "./comparison.mjs";

// Build the extension adapter with a narrow public metadata API. Importing
// the full Bitwarden barrel can retain auth and transport initializers.
const managed = await compareBundle("tests/pateat.mjs", "pateat", "browser");
const metadataOnly = new Set(["catalog.ts", "uri.ts", "passkeys.ts", "errors.ts"]);
for (const path of managed) {
  if (
    (path.includes("packages/bitwarden/src/") && !metadataOnly.has(path.split("/").at(-1))) ||
    path.includes("sdk-internal") ||
    path.includes("bw_client") ||
    path.includes("__fixtures__") ||
    path.startsWith("enrollment/") ||
    path.startsWith("workers/")
  ) {
    throw new Error("Unexpected dependency in the managed extension: " + path);
  }
}
writeFileSync(".build/pateat.inputs.json", JSON.stringify(managed));
const regexEntry = ".reference/apps/extension/src/crypto/regex-worker.ts";
const regexInputs = await compareBundle(regexEntry, "regex-worker", "browser");
if (regexInputs.length !== 1 || regexInputs[0] !== regexEntry) {
  throw new Error("The isolated regex Worker must remain self-contained");
}

// The lower-level owner unlock that only the comparison uses.
const owner = await compareBundle("tests/harness/owner.mjs", "owner", "browser");
if (
  owner.length !== 2 ||
  !owner.includes("tests/harness/owner.mjs") ||
  !owner.includes("workers/wire.mjs")
)
  throw new Error("Unexpected owner page dependency");
const unlock = await compareBundle("tests/harness/unlock-worker.mjs", "unlock-worker", "browser");
if (
  !unlock.some((path) => path.includes("@bitwarden/sdk-internal/")) ||
  unlock.some(
    (path) =>
      path.includes("__fixtures__") ||
      path.includes("/transport.ts") ||
      path.startsWith("packages/client/") ||
      (path.startsWith("workers/") && path !== "workers/wire.mjs"),
  )
) {
  throw new Error("Unexpected unlock Worker dependency");
}
// Worker builds with entrypoints that the production build must not have.
for (const name of ["vault", "sync"])
  await compareBundle(`tests/harness/${name}.mjs`, "harness-" + name);

// Compile only the checked-in test entrypoints. Never pick up a stale bundle.
await compareBundle("tests/owner-page.mjs", "owner-page", "browser");
const tests = [];
for (const file of readdirSync("tests")
  .filter((path) => path.endsWith(".test.mjs"))
  .sort()) {
  const name = file.slice(0, -4);
  await compareBundle("tests/" + file, name, "node");
  tests.push(".build/" + file);
}
if (tests.length === 0) throw new Error("No tests found");
// The files share no port, directory or container, so they run side by side.
execFileSync(
  process.execPath,
  ["--test", `--test-concurrency=${availableParallelism()}`, "--test-reporter=spec", ...tests],
  { stdio: "inherit" },
);
