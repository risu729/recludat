import { copyFileSync, writeFileSync, readFileSync } from "node:fs";
import { join } from "node:path";

export const assets = new Map([
  ["/", ["text/html", '<!doctype html><script type="module" src="/probe.mjs"></script>']],
  ["/probe.mjs", ["text/javascript", readFileSync("tests/enrollment-provider-page.mjs")]],
  ["/provider.mjs", ["text/javascript", readFileSync(".build/provider.mjs")]],
  ["/provider-worker.mjs", ["text/javascript", readFileSync(".build/provider-worker.mjs")]],
  [
    "/provider.wasm",
    [
      "application/wasm",
      readFileSync("node_modules/@bitwarden/sdk-internal/bitwarden_wasm_internal_bg.wasm"),
    ],
  ],
]);
export const policy =
  "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; connect-src 'self'";

export function extension(home, origins) {
  writeFileSync(
    join(home, "manifest.json"),
    JSON.stringify({
      name: "Synthetic owner probe",
      version: "1.0",
      manifest_version: 3,
      host_permissions: origins.map((origin) => origin + "/*"),
      background: { service_worker: "background.js" },
      content_security_policy: {
        extension_pages:
          "script-src 'self' 'wasm-unsafe-eval'; object-src 'none'; connect-src 'self' " +
          origins.join(" "),
      },
    }),
  );
  writeFileSync(join(home, "background.js"), "chrome.runtime.onInstalled.addListener(()=>{});");
  writeFileSync(
    join(home, "test.html"),
    '<!doctype html><script type="module" src="probe.mjs"></script>',
  );
  copyFileSync("tests/enrollment-provider-page.mjs", join(home, "probe.mjs"));
  for (const file of ["provider.mjs", "provider-worker.mjs"]) {
    copyFileSync(".build/" + file, join(home, file));
  }
  copyFileSync(
    "node_modules/@bitwarden/sdk-internal/bitwarden_wasm_internal_bg.wasm",
    join(home, "provider.wasm"),
  );
}
