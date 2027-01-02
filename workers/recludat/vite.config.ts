import { cloudflare } from "@cloudflare/vite-plugin";
import { relative, resolve } from "node:path";
import { defineConfig, type Plugin } from "vite";

const root = resolve(import.meta.dirname, "../..");

// What the Worker may consist of. It decrypts with its own WebAssembly.
const allowed = (path: string) =>
  !/__fixtures__|^tests\/|\/tests\/|^\.reference\//u.test(path) &&
  (!path.startsWith("enrollment/") ||
    /^enrollment\/provider-(?:sync|session|protocol|relay|order)\.mjs$/u.test(path)) &&
  // The browser's SDK and the code that handles the master password.
  !/sdk-internal|local-crypto\.ts|\/auth-crypto\.ts/u.test(path) &&
  // Dependencies of the provider for the local vault in the browser.
  !/node_modules\/(?:otpauth|cbor2)\//u.test(path);

// Stops the build at any other source that is part of the output.
const boundary: Plugin = {
  name: "worker-boundary",
  applyToEnvironment: ({ name }) => name !== "client",
  generateBundle(_, files) {
    const sources = Object.values(files).flatMap((file) =>
      file.type === "chunk"
        ? Object.entries(file.modules).filter(([, { renderedLength }]) => renderedLength > 0)
        : [],
    );
    const paths = sources.map(([id]) => relative(root, id.replace(/^\0/u, "")));
    if (!paths.includes("workers/recludat/index.mjs")) this.error("The Worker's code is missing");
    const wrong = paths.filter((path) => !allowed(path));
    if (wrong.length > 0) this.error("Not allowed in the Worker: " + wrong.join(", "));
  },
};

export default defineConfig({ build: { minify: true }, plugins: [cloudflare(), boundary] });
