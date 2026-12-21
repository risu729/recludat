import { resolve, sep } from "node:path";
import { bundle } from "./bundle.mjs";

const reference = resolve(".reference");

// The pinned Pateat source was written and tested against the SDK release in
// package.json's @bitwarden/sdk-internal-reference. Its SDK imports load that
// release, so a provider SDK update cannot change the oracle.
const referenceSdk = {
  name: "reference-sdk",
  setup(bundler) {
    bundler.onResolve({ filter: /^@bitwarden\/sdk-internal(?:\/|$)/ }, ({ path, importer }) =>
      importer.startsWith(reference + sep)
        ? {
            path: path.replace("@bitwarden/sdk-internal", "@bitwarden/sdk-internal-reference"),
            external: true,
          }
        : undefined,
    );
  },
};

// The pinned extension is a test oracle, never a production dependency.
export function compareBundle(source, name, platform) {
  return bundle(
    source,
    name,
    platform,
    {
      pateat: reference,
      "@pateat/bitwarden": resolve(
        platform === "browser"
          ? "tests/pateat-metadata.mjs"
          : ".reference/packages/bitwarden/src/index.ts",
      ),
      "@pateat/contracts": resolve(".reference/packages/contracts/src/index.ts"),
    },
    platform === "node" ? [referenceSdk] : [],
  );
}
