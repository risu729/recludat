import { build } from "esbuild";
import { mkdirSync } from "node:fs";
import { resolve } from "node:path";

mkdirSync(".build", { recursive: true });
export async function bundle(source, name, platform = "neutral") {
  const result = await build({
    entryPoints: [source],
    outfile: `.build/${name}.mjs`,
    target: "es2024",
    platform,
    ...(name === "mcp" ? { conditions: ["workerd"] } : {}),
    mainFields: ["module", "main"],
    format: "esm",
    bundle: true,
    metafile: true,
    minify: true,
    legalComments: "inline",
    alias: {
      pateat: resolve(".reference"),
      "@pateat/bitwarden": resolve(
        platform === "browser"
          ? "client/pateat-metadata.mjs"
          : ".reference/packages/bitwarden/src/index.ts",
      ),
      "@pateat/contracts": resolve(".reference/packages/contracts/src/index.ts"),
    },
    plugins: [
      {
        name: "worker-wasm",
        setup(bundler) {
          bundler.onResolve({ filter: /bw_client_bg\.wasm$/ }, () => ({
            path: "./bw_client_bg.wasm",
            external: true,
          }));
        },
      },
    ],
    external: [
      "cloudflare:workers",
      "*.wasm",
      ...(platform === "node"
        ? ["@bitwarden/sdk-internal/*", "@modelcontextprotocol/*", "miniflare", "playwright"]
        : []),
    ],
  });
  return [
    ...new Set(
      Object.values(result.metafile.outputs).flatMap((output) =>
        Object.entries(output.inputs)
          .filter(([, info]) => info.bytesInOutput > 0)
          .map(([path]) => path),
      ),
    ),
  ];
}
