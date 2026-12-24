import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { chromium } from "playwright";

const origin = "https://owner.example.test";
const source = (name) => readFileSync("enrollment/page/" + name);
const pages = new Map([
  ["/enroll", ["text/html", source("index.html")]],
  ["/enroll/", ["text/html", source("index.html")]],
  ["/enroll/style.css", ["text/css", source("style.css")]],
  ["/enroll/index.mjs", ["text/javascript", source("index.mjs")]],
]);

// Serve the unbundled entrypoint and replace its sole import at the network
// boundary. Only fixed test values are used. Keep just counts and pass/fail.
const fixture = `
  const mock = globalThis.mock = {
    state: INITIAL_STATE, reads: 0, enrolls: 0, aborts: 0, revocations: 0,
    steps: [], replies: 0, versions: INITIAL_VERSIONS, deletions: 0, checked: true, server: "cloud-us",
    connected: CONNECTED
  };
  const refuse = () => { throw new Error("private test diagnostic"); };
  export async function registrationState() {
    mock.reads++;
    if (mock.state === "error") refuse();
    return { state: mock.state, account: mock.state === "active" ? mock.connected : null };
  }
  export async function register(input, { challenge, signal, onCommit }) {
    mock.enrolls++;
    if (mock.unreachable) throw new Error("unreachable");
    mock.checked &&= input.password === "synthetic input &?#" &&
      input.email === "example@example.test" && input.server === mock.server &&
      !document.querySelector("#password").value && !document.querySelector("#email").value;
    signal.addEventListener("abort", () => { mock.aborts++; }, { once: true });
    if (mock.wait) {
      await new Promise(resolve => signal.addEventListener("abort", resolve, { once: true }));
    }
    for (const [request, expected] of mock.steps) {
      const answer = await challenge(request);
      mock.checked &&= JSON.stringify(answer) === JSON.stringify(expected) &&
        !document.querySelector("#code").value;
      mock.replies++;
    }
    if (signal.aborted || !mock.checked) refuse();
    onCommit();
    if (mock.delayFinish) await new Promise(resolve => { mock.finish = resolve; });
    if (mock.fail) {
      mock.state = "incomplete";
      refuse();
    }
    mock.state = "active";
    if (mock.lostReply) refuse();
    return true;
  }
  export async function savedHistory() {
    if (mock.versions === "error") refuse();
    return { versions: mock.versions, changes: mock.versions * 2 };
  }
  export async function deleteHistory() {
    mock.deletions++;
    if (mock.failDelete) refuse();
    mock.versions = 0;
    return true;
  }
  export async function revoke() {
    mock.revocations++;
    if (mock.failRevoke) refuse();
    mock.state = "empty";
    return true;
  }
`;

async function probe(
  run,
  {
    initial = "empty",
    versions = 0,
    connected = null,
    path = "/enroll",
    host = origin,
    js = true,
    frame = false,
    controlled = false,
  } = {},
) {
  const browser = await chromium.launch({ channel: "chromium" });
  try {
    const context = await browser.newContext({ serviceWorkers: "block", javaScriptEnabled: js });
    const unexpected = [];
    await context.route("**/*", async (route) => {
      const request = route.request();
      const url = new URL(request.url());
      const file =
        url.pathname === "/registration.mjs"
          ? [
              "text/javascript",
              fixture
                .replace("INITIAL_STATE", JSON.stringify(initial))
                .replace("INITIAL_VERSIONS", JSON.stringify(versions))
                .replace("CONNECTED", JSON.stringify(connected)),
            ]
          : pages.get(url.pathname);
      if (
        !file ||
        url.origin !== host ||
        url.search ||
        request.method() !== "GET" ||
        request.postData() !== null
      ) {
        unexpected.push("network");
        return route.abort();
      }
      return route.fulfill({
        contentType: file[0],
        body: file[1],
        headers: { "Cache-Control": "no-store" },
      });
    });
    const tab = await context.newPage();
    if (controlled)
      await tab.addInitScript(() => {
        Object.defineProperty(navigator, "serviceWorker", { value: { controller: {} } });
      });
    tab.setDefaultTimeout(10_000);
    // Chromium emits this fixed diagnostic even with JavaScript disabled.
    // Deliberately omit a form so native submission can never carry secrets.
    tab.on("console", (entry) => {
      if (
        entry.type() === "verbose" &&
        !entry.args().length &&
        entry.text() ===
          "[DOM] Password field is not contained in a form: (More info: https://goo.gl/9p2vKq) %o"
      )
        return;
      unexpected.push("console");
    });
    for (const event of ["pageerror", "popup", "websocket", "worker"])
      tab.on(event, () => unexpected.push(event));
    if (frame) await tab.setContent('<iframe src="' + host + path + '"></iframe>');
    else await tab.goto(host + path);
    const page = frame ? tab.frames()[1] : tab;
    await run(page);
    assert.equal(page.url() === host + path, true);
    assert.equal(
      await page.evaluate(() => !document.body.textContent.includes("private test diagnostic")),
      true,
    );
    if (host === origin && !frame && js) {
      assert.equal(
        await page.evaluate(
          async () =>
            !localStorage.length &&
            !sessionStorage.length &&
            !(await indexedDB.databases()).length &&
            !(await caches.keys()).length &&
            !document.cookie &&
            globalThis.mock.checked,
        ),
        true,
      );
    }
    assert.equal((await context.cookies()).length, 0);
    assert.deepEqual(unexpected, []);
  } finally {
    await browser.close();
  }
}

const heading = (page, name) => page.getByRole("heading", { name, exact: true }).waitFor();
const click = (page, name) => page.getByRole("button", { name, exact: true }).click();
const mfa = (providers) => ({ kind: "mfa-required", providers });
const code = "001234";

async function begin(page, steps, server = "cloud-us", address) {
  await heading(page, "No vault connected");
  await page.evaluate(
    ({ steps, server }) => {
      Object.assign(globalThis.mock, { steps, server });
    },
    { steps, server },
  );
  await page
    .getByLabel("Server", { exact: true })
    .selectOption(address === undefined ? server : "vaultwarden");
  if (address !== undefined) await page.getByLabel("Vaultwarden address").fill(address);
  await page.getByLabel("Email address").fill("example@example.test");
  await page.getByLabel("Master password").fill("synthetic input &?#");
  await page.getByLabel("Master password").press("Enter");
  assert.equal(await page.getByRole("button", { name: "Enroll vault" }).isDisabled(), true);
  await page.getByRole("checkbox").check();
  await click(page, "Enroll vault");
  assert.equal(await page.evaluate(() => !document.querySelector("#password").value), true);
}

test("Owner UI requests an email code once, handles device verification and clears all inputs", () =>
  probe(
    async (page) => {
      await page.setViewportSize({ width: 320, height: 720 });
      await begin(
        page,
        [
          [mfa([0, 1]), { sendEmail: true }],
          [mfa([0, 1]), { provider: 1, code }],
          [{ kind: "new-device-verification-required" }, { newDeviceOtp: code }],
        ],
        "cloud-eu",
      );
      await heading(page, "Two-step login");
      await page.getByLabel("Verification method").selectOption("1");
      await click(page, "Send email code");
      await page.waitForFunction(() => globalThis.mock.replies === 1);
      await heading(page, "Two-step login");
      assert.equal(await page.locator("#send").isVisible(), false);
      await page.getByLabel("Six-digit code").fill("12345");
      await click(page, "Verify code");
      await page.getByRole("alert").waitFor();
      assert.equal(await page.evaluate(() => !document.querySelector("#code").value), true);
      await page.getByLabel("Six-digit code").fill(code);
      await click(page, "Verify code");
      await heading(page, "Verify this device");
      assert.equal(await page.locator("#methods").isVisible(), false);
      await page.getByLabel("Six-digit code").fill(code);
      await click(page, "Verify code");
      await heading(page, "Vault connected");
      assert.match(
        await page.getByRole("status").innerText(),
        /^example@example\.test on bitwarden\.eu is connected\. Enrollment is complete\./u,
      );
      assert.equal(await page.evaluate(() => globalThis.mock.replies), 3);
      assert.equal(
        await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth),
        true,
      );
    },
    { path: "/enroll/" },
  ));

test("Owner UI takes the address of a Vaultwarden server and names the server in the consent", () =>
  probe(async (page) => {
    await heading(page, "No vault connected");
    const consent = page.getByRole("checkbox");
    const address = page.getByLabel("Vaultwarden address");
    const named = async (name) =>
      assert.equal(await page.locator("#destination").innerText(), name);
    const choose = (label) =>
      page.getByLabel("Server", { exact: true }).selectOption({ label: label });
    await named("the selected server");
    await choose("Bitwarden US · bitwarden.com");
    await named("bitwarden.com");
    assert.equal(await address.isVisible(), false);
    await consent.check();
    await choose("Vaultwarden · your own server");
    // Consent never carries over to another server.
    assert.equal(await consent.isChecked(), false);
    await named("the selected server");
    for (const [typed, reason] of [
      ["", /full HTTPS address/u],
      ["vault.example.test", /full HTTPS address/u],
      ["http://vault.example.test", /full HTTPS address/u],
      ["https://*.example.test", /full HTTPS address/u],
      ["https://vault.example.test/vault", /without a path/u],
      ["https://vault.example.test/?a", /without a path/u],
      ["https://vault.example.test/#a", /without a path/u],
      ["https://user@vault.example.test", /without a path/u],
      ["https://vault.bitwarden.com", /Choose Bitwarden US or Bitwarden EU/u],
      ["https://bitwarden.eu", /Choose Bitwarden US or Bitwarden EU/u],
    ]) {
      await address.fill(typed);
      await named("the selected server");
      await consent.check();
      await click(page, "Enroll vault");
      assert.match(await page.getByRole("alert").innerText(), reason);
      assert.equal(await consent.isChecked(), false);
      assert.equal(await address.inputValue(), typed);
    }
    await address.fill("https://vault.example.test");
    await named("vault.example.test");
    await consent.check();
    await address.press("End");
    await address.press("s");
    assert.equal(await consent.isChecked(), false);
    await named("vault.example.tests");
    // A script can change the field without an event.
    await consent.check();
    await page.evaluate(() => {
      document.querySelector("#address").value = "https://changed.example.test";
    });
    await click(page, "Enroll vault");
    assert.match(await page.getByRole("alert").innerText(), /server changed/u);
    assert.equal(await consent.isChecked(), false);
    await named("changed.example.test");
    assert.equal(await page.evaluate(() => globalThis.mock.enrolls), 0);
    // A failed attempt keeps the address, but nothing that signs in.
    await page.evaluate(() => {
      globalThis.mock.unreachable = true;
    });
    const server = "https://xn--vlt-qla.example.test:8443";
    await begin(page, [], server, "HTTPS://Vält.example.test:8443/");
    await page.getByRole("alert").waitFor();
    assert.match(
      await page.getByRole("alert").innerText(),
      /No usable answer from xn--vlt-qla\.example\.test:8443/u,
    );
    assert.equal(await address.inputValue(), "HTTPS://Vält.example.test:8443/");
    await named("xn--vlt-qla.example.test:8443");
    assert.equal(await page.getByLabel("Email address").inputValue(), "");
    await page.evaluate(() => {
      globalThis.mock.unreachable = false;
    });
    await begin(page, [], server, server);
    await heading(page, "Vault connected");
    await page.evaluate(() => window.dispatchEvent(new PageTransitionEvent("pagehide")));
    assert.equal(await page.evaluate(() => document.querySelector("#address").value), "");
  }));

test("Owner UI names the connected account and its server", async () => {
  const states = [
    ["cloud-us", "owner@example.test on bitwarden.com is connected."],
    ["https://vault.example.test", "owner@example.test on vault.example.test is connected."],
    [null, "Recludat has a stored connection but could not read its account."],
  ];
  for (const [server, expected] of states) {
    const connected = server && { email: "owner@example.test", server };
    await probe(
      async (page) => {
        await heading(page, "Vault connected");
        assert.equal(await page.getByRole("status").innerText(), expected);
      },
      { initial: "active", connected },
    );
  }
});

test("Owner UI cancels an unanswered challenge and resets the next enrollment", () =>
  probe(async (page) => {
    await begin(page, [
      [mfa([1]), { sendEmail: true }],
      [mfa([1]), { provider: 1, code }],
    ]);
    await click(page, "Send email code");
    await page.waitForFunction(() => globalThis.mock.replies === 1);
    await page.getByLabel("Six-digit code").fill(code);
    await click(page, "Cancel enrollment");
    await heading(page, "No vault connected");
    assert.equal(
      await page.evaluate(
        () =>
          globalThis.mock.aborts === 1 &&
          !document.querySelector("#code").value &&
          !document.querySelector("#consent").checked,
      ),
      true,
    );
    await begin(page, [[mfa([0]), { provider: 0, code }]]);
    await heading(page, "Two-step login");
    assert.equal(await page.locator("#send").isVisible(), false);
    assert.equal(await page.locator("#methods").isVisible(), false);
    await page.getByLabel("Six-digit code").fill(code);
    await click(page, "Verify code");
    await heading(page, "Vault connected");
    assert.equal(await page.evaluate(() => globalThis.mock.enrolls), 2);
  }));

test("Owner UI clears invalid submissions, cancels pending sign-in and locks on page exit", () =>
  probe(async (page) => {
    await heading(page, "No vault connected");
    await page.getByLabel("Master password").fill("synthetic input &?#");
    await page.getByRole("checkbox").check();
    await click(page, "Enroll vault");
    await page.getByRole("alert").waitFor();
    assert.equal(
      await page.evaluate(
        () => !document.querySelector("#password").value && !globalThis.mock.enrolls,
      ),
      true,
    );
    await page.evaluate(() => {
      globalThis.mock.wait = true;
    });
    await begin(page, []);
    await click(page, "Cancel enrollment");
    await heading(page, "No vault connected");
    assert.equal(await page.evaluate(() => globalThis.mock.aborts === 1), true);
    await page.getByLabel("Master password").fill("synthetic input &?#");
    await page.evaluate(() => window.dispatchEvent(new PageTransitionEvent("pagehide")));
    await heading(page, "Enrollment unavailable");
    assert.equal(await page.evaluate(() => !document.querySelector("#password").value), true);
    await page.evaluate(() =>
      window.dispatchEvent(new PageTransitionEvent("pageshow", { persisted: true })),
    );
    await heading(page, "No vault connected");
    assert.equal(await page.evaluate(() => globalThis.mock.reads), 3);
  }));

test("Owner UI stops cancellation at commit and rechecks interrupted finishes", async () => {
  for (const outcome of ["confirmed", "lost", "restored"]) {
    await probe(async (page) => {
      await page.evaluate((lostReply) => {
        Object.assign(globalThis.mock, { delayFinish: true, lostReply });
      }, outcome === "lost");
      await begin(page, []);
      await heading(page, "Finalizing enrollment…");
      assert.equal(await page.locator("#cancel").isVisible(), false);
      assert.equal(await page.locator("#cancel").isDisabled(), true);
      // Even a click queued before the transition must have no effect.
      await page.locator("#cancel").dispatchEvent("click");
      await heading(page, "Finalizing enrollment…");
      if (outcome === "restored") {
        await page.evaluate(() => {
          window.dispatchEvent(new PageTransitionEvent("pagehide"));
          globalThis.mock.state = "active";
          window.dispatchEvent(new PageTransitionEvent("pageshow", { persisted: true }));
        });
        await heading(page, "Vault connected");
      }
      await page.evaluate(() => globalThis.mock.finish());
      await heading(page, "Vault connected");
      assert.equal(await page.evaluate(() => globalThis.mock.aborts), 0);
      assert.equal(
        await page.evaluate(() => globalThis.mock.reads),
        outcome === "confirmed" ? 1 : 2,
      );
      assert.equal(
        (await page.getByRole("status").innerText()).includes("Enrollment is complete"),
        outcome === "confirmed",
      );
      if (outcome !== "confirmed") {
        assert.match(await page.getByRole("alert").innerText(), /could not confirm/);
      }
    });
  }
});

test("Owner UI refuses unknown challenges and rechecks partial enrollment after a failure", () =>
  probe(async (page) => {
    await begin(page, [[mfa([9]), null]]);
    await heading(page, "No vault connected");
    await page.getByRole("alert").waitFor();
    await page.evaluate(() => {
      globalThis.mock.fail = true;
    });
    await begin(page, []);
    await heading(page, "Enrollment needs attention");
    assert.match(await page.getByRole("status").innerText(), /incomplete or could not be verified/);
    assert.equal(await page.locator("#updates").isVisible(), false);
    assert.equal(await page.locator("#setup").isVisible(), false);
    assert.equal(await page.evaluate(() => globalThis.mock.reads), 3);
  }));

test("Owner UI blocks replacement and requires a separate confirmation and restart", async () => {
  for (const initial of ["active", "incomplete"]) {
    await probe(
      async (page) => {
        const title = initial === "active" ? "Vault connected" : "Enrollment needs attention";
        await heading(page, title);
        assert.equal(await page.locator("#updates").isVisible(), initial === "active");
        assert.equal(await page.locator("#setup").isVisible(), false);
        assert.equal(await page.locator("#confirm").isDisabled(), true);
        await click(page, "Revoke connection");
        await click(page, "Keep connection");
        await heading(page, title);
        assert.equal(await page.evaluate(() => globalThis.mock.revocations), 0);
        await page.evaluate(() => {
          globalThis.mock.failRevoke = true;
        });
        await click(page, "Revoke connection");
        await click(page, "Confirm revocation");
        await heading(page, title);
        await page.getByRole("alert").waitFor();
        await page.evaluate(() => {
          globalThis.mock.failRevoke = false;
        });
        await click(page, "Revoke connection");
        await click(page, "Confirm revocation");
        await heading(page, "Connection revoked");
        assert.equal(await page.locator("#setup").isVisible(), false);
        await click(page, "Start new enrollment");
        await heading(page, "No vault connected");
        assert.equal(
          await page.evaluate(() => globalThis.mock.revocations === 2 && !globalThis.mock.enrolls),
          true,
        );
      },
      { initial },
    );
  }
});

test("Owner UI deletes the saved history separately from the connection", async () => {
  for (const [initial, title] of [
    ["active", "Vault connected"],
    ["empty", "No vault connected"],
  ]) {
    await probe(
      async (page) => {
        await heading(page, title);
        await page.getByText("overwrote a value (3) and records of its changes (6)").waitFor();
        await click(page, "Delete saved history");
        await heading(page, "Delete saved history?");
        assert.equal(await page.locator("#setup, #connected").locator("visible=true").count(), 0);
        await click(page, "Keep saved history");
        await heading(page, title);
        assert.equal(await page.evaluate(() => globalThis.mock.deletions), 0);
        await page.evaluate(() => {
          globalThis.mock.failDelete = true;
        });
        await click(page, "Delete saved history");
        await click(page, "Confirm deletion");
        await heading(page, title);
        await page.getByRole("alert").waitFor();
        await page.evaluate(() => {
          globalThis.mock.failDelete = false;
        });
        await click(page, "Delete saved history");
        await click(page, "Confirm deletion");
        await heading(page, title);
        await page.waitForFunction(() => globalThis.mock.versions === 0);
        assert.equal(await page.locator("#saved").isVisible(), false);
        assert.equal(await page.evaluate(() => globalThis.mock.revocations), 0);
      },
      { initial, versions: 3 },
    );
  }
  // The connection stays manageable when the count is unavailable.
  await probe(
    async (page) => {
      await heading(page, "Vault connected");
      assert.equal(await page.locator("#saved").isVisible(), false);
      await click(page, "Revoke connection");
      await heading(page, "Revoke connection?");
    },
    { initial: "active", versions: "error" },
  );
});

test("Owner UI stays inert without JavaScript, trusted top-level HTTPS or a known state", async () => {
  for (const options of [
    { js: false },
    { host: "http://owner.example.test" },
    { frame: true },
    { controlled: true },
    { initial: "error" },
  ]) {
    await probe(async (page) => {
      assert.equal(
        await page.locator("form, input[name], a[href], script:not([src]), [style], style").count(),
        0,
      );
      assert.equal(await page.locator("input:not([autocomplete=off])").count(), 0);
      assert.equal(await page.locator("input:enabled").count(), 0);
      if (options.initial) {
        await heading(page, "Connection unavailable");
        await page.evaluate(() => {
          globalThis.mock.state = "empty";
        });
        await click(page, "Check again");
        await heading(page, "No vault connected");
      } else if (options.js !== false) {
        await heading(page, "Enrollment unavailable");
        assert.equal(await page.evaluate(() => globalThis.mock.reads), 0);
      }
    }, options);
  }
});
