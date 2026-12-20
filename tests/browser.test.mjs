import { test } from "node:test";
import assert from "node:assert/strict";
import { chromium } from "playwright";
import { copyFileSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { compare } from "./setup.mjs";
import { makeBackend, setupSnapshot } from "./managed.mjs";

test("A packaged MV3 page runs the client WASM, managed adapter and isolated regex Worker", () =>
  compare("regex", async ({ prepared, local, enrollment }) => {
    const mock = await setupSnapshot(prepared, enrollment);
    assert.equal(await mock.stage(), true);
    const { context } = makeBackend(mock.client, mock.account);
    const home = mkdtempSync(join(tmpdir(), "recludat-mv3-"));
    let browser;
    try {
      writeFileSync(
        join(home, "manifest.json"),
        JSON.stringify({
          manifest_version: 3,
          name: "Synthetic client probe",
          version: "1.0",
          background: { service_worker: "background.js" },
          content_security_policy: {
            extension_pages:
              "script-src 'self' 'wasm-unsafe-eval'; object-src 'none'; connect-src 'self'",
          },
        }),
      );
      writeFileSync(join(home, "background.js"), "chrome.runtime.onInstalled.addListener(()=>{});");
      writeFileSync(
        join(home, "test.html"),
        '<!doctype html><script type="module" src="probe.mjs"></script>',
      );
      copyFileSync("tests/extension.mjs", join(home, "probe.mjs"));
      for (const file of ["pateat.mjs", "credential_client_bg.wasm", "regex-worker.mjs"]) {
        copyFileSync(".build/" + file, join(home, file));
      }
      browser = await chromium.launchPersistentContext("", {
        channel: "chromium",
        args: ["--disable-extensions-except=" + home, "--load-extension=" + home],
      });
      const sw =
        browser.serviceWorkers()[0] ??
        (await browser.waitForEvent("serviceworker", { timeout: 20000 }));
      const url = new URL(sw.url());
      assert.equal(url.protocol, "chrome-extension:");
      const tab = await browser.newPage();
      const events = [];
      tab.on("console", (entry) => events.push(entry.type()));
      tab.on("pageerror", () => events.push("pageerror"));
      tab.on("request", (request) => {
        if (!request.url().startsWith("chrome-extension://" + url.host + "/"))
          events.push("unexpected request");
      });
      const workers = [];
      tab.on("worker", (worker) => workers.push(new URL(worker.url()).pathname));
      await tab.exposeFunction("syntheticExchange", async (raw, assertion) => {
        try {
          return await mock.send(raw, assertion);
        } catch {
          return null;
        }
      });
      const select = () =>
        tab.evaluate((args) => globalThis.startProbe(args), {
          context,
          account: mock.account,
          expectedId: local.items[0].id,
        });
      const use = () => tab.evaluate(() => globalThis.useProbe());
      await tab.goto(new URL("/test.html", url).href);
      await tab.waitForFunction(() => typeof globalThis.startProbe === "function", undefined, {
        timeout: 10000,
      });
      assert.equal(await select(), true);
      assert.equal(await use(), "received");
      assert.equal(await use(), "unavailable");
      assert.ok(workers.includes("/regex-worker.mjs"));
      await tab.reload();
      await tab.waitForFunction(() => typeof globalThis.startProbe === "function", undefined, {
        timeout: 10000,
      });
      assert.equal(await select(), true);
      mock.record.active = false;
      assert.equal(await use(), "unavailable");
      assert.deepEqual(events, []);
    } finally {
      try {
        await browser?.close();
      } finally {
        rmSync(home, { recursive: true, force: true });
      }
    }
  }));
