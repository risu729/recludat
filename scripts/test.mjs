import { execFileSync } from "node:child_process";
import { readdirSync } from "node:fs";
import { bundle } from "./bundle.mjs";

// Compile only the checked-in test entrypoints. Never pick up a stale bundle.
await bundle("tests/owner-page.mjs", "owner-page", "browser");
const tests = [];
for (const file of readdirSync("tests")
  .filter((path) => path.endsWith(".test.mjs"))
  .sort()) {
  const name = file.slice(0, -4);
  await bundle("tests/" + file, name, "node");
  tests.push(".build/" + file);
}
if (tests.length === 0) throw new Error("No tests found");
execFileSync(
  process.execPath,
  ["--test", "--test-concurrency=1", "--test-reporter=spec", ...tests],
  { stdio: "inherit" },
);
