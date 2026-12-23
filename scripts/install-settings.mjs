import { firstRelease } from "./first-release.mjs";

console.log(
  (await firstRelease(process.env))
    ? "Published the MCP Worker with its settings."
    : "The MCP Worker is already deployed. Nothing to install.",
);
