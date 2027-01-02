import { build } from "esbuild";
import { mkdirSync } from "node:fs";

mkdirSync(".build", { recursive: true });
export async function bundle(source, name, platform = "neutral", alias, extraPlugins = []) {
  const result = await build({
    entryPoints: [source],
    outfile: `.build/${name}.mjs`,
    target: "es2024",
    platform,
    ...(name === "recludat" ? { conditions: ["workerd"] } : {}),
    mainFields: ["module", "main"],
    format: "esm",
    bundle: true,
    metafile: true,
    minify: true,
    legalComments: "inline",
    alias,
    plugins: [
      ...extraPlugins,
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
        ? [
            "@bitwarden/sdk-internal/*",
            "@bitwarden/sdk-internal-reference/*",
            "@modelcontextprotocol/*",
            "miniflare",
            "playwright",
          ]
        : []),
    ],
  });
  if (
    !alias &&
    Object.keys(result.metafile.inputs).some(
      (path) =>
        path.startsWith(".reference/") ||
        path.startsWith("tests/") ||
        path.includes("/__fixtures__/") ||
        path.endsWith(".test.ts"),
    )
  )
    throw new Error("Comparison sources cannot be production dependencies");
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
