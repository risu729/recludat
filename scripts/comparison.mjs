import { resolve } from "node:path";
import { bundle } from "./bundle.mjs";

// The pinned extension is a test oracle, never a production dependency.
export function compareBundle(source, name, platform) {
  return bundle(source, name, platform, {
    pateat: resolve(".reference"),
    "@pateat/bitwarden": resolve(
      platform === "browser"
        ? "tests/pateat-metadata.mjs"
        : ".reference/packages/bitwarden/src/index.ts",
    ),
    "@pateat/contracts": resolve(".reference/packages/contracts/src/index.ts"),
  });
}
