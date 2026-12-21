import { initialize } from "./private-keys.mjs";

// A failed write may already have committed. Never forward an exception,
// dump request data or retry the workflow.
try {
  await initialize(process.env);
  console.log("Verified both private Workers after initial setup.");
} catch {
  console.error("Initial setup stopped. Check both versions and binding names before recovery.");
  process.exitCode = 1;
}
