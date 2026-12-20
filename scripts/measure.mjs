// Run each sample in a fresh process. Emit timings and counts only.
import { execFileSync } from "node:child_process";
import { bundle } from "./bundle.mjs";

await bundle("tests/measure.mjs", "measure", "node");
for (const count of [129, 1024]) {
  execFileSync(process.execPath, [".build/measure.mjs", String(count)], { stdio: "inherit" });
}
