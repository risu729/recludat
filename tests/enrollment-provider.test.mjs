import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { extension } from "./enrollment-provider-browser.mjs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { isDeepStrictEqual } from "node:util";
import { chromium } from "playwright";
import {
  accountProfile,
  accountUserId,
  syntheticJwt,
} from "pateat/packages/bitwarden/src/__fixtures__/account";
import { v1Email, v1Password } from "pateat/packages/bitwarden/src/__fixtures__/crypto";
import { nodeSdk } from "pateat/packages/bitwarden/src/__fixtures__/node-sdk";
import { derivePasswordAuthentication } from "pateat/packages/bitwarden/src/auth-crypto";
import { rawFixture } from "./fixtures.mjs";
import { compare } from "./setup.mjs";
import { admitProviderSession, refreshProvider } from "../enrollment/provider-sync.mjs";

const origins = ["com", "eu"].flatMap((suffix) =>
  ["api", "identity"].map((service) => "https://" + service + ".bitwarden." + suffix),
);
const identity = origins[1];
const api = origins[0];
const setup = {
  connectionId: accountProfile.connectionId,
  userId: accountUserId,
  email: v1Email.toUpperCase(),
  password: v1Password,
  server: "cloud-us",
};
const legacy = { kdf: 0, kdfIterations: 100_000, kdfMemory: null, kdfParallelism: null };
const mfa = {
  error: "invalid_grant",
  TwoFactorProviders2: { 0: null, 1: { Email: "masked" }, 7: null },
  TwoFactorProviders: [0, 1, 7],
};
const newDevice = { error: "device_error", error_description: "New device verification required" };
const preloginPath = "/accounts/prelogin/password";
const tokenPath = "/connect/token";
const emailPath = "/two-factor/send-email-login";
const syncPath = "/sync";

async function withProbe(run) {
  const home = mkdtempSync(join(tmpdir(), "recludat-owner-"));
  let browser;
  try {
    extension(home, origins);
    browser = await chromium.launchPersistentContext("", {
      channel: "chromium",
      offline: true,
      args: [
        "--disable-extensions-except=" + home,
        "--load-extension=" + home,
        "--host-resolver-rules=MAP * ~NOTFOUND",
      ],
    });
    const events = [];
    let mock;
    await browser.route("**/*", async (route) => {
      try {
        const request = route.request();
        if (request.url().startsWith("chrome-extension://")) return await route.continue();
        return await mock(route, request);
      } catch {
        events.push("unexpected request");
        return route.abort();
      }
    });
    const background =
      browser.serviceWorkers()[0] ??
      (await browser.waitForEvent("serviceworker", { timeout: 20_000 }));
    const tab = await browser.newPage();
    tab.on("console", () => events.push("console"));
    tab.on("pageerror", () => events.push("pageerror"));
    tab.on("websocket", () => events.push("websocket"));
    const closed = [];
    tab.on("worker", (worker) => {
      if (new URL(worker.url()).pathname !== "/provider-worker.mjs") events.push("other Worker");
      closed.push(new Promise((resolve) => worker.once("close", resolve)));
    });
    await tab.goto(new URL("/test.html", background.url()).href);
    await tab.waitForFunction(() => typeof globalThis.providerProbe === "function", undefined, {
      timeout: 10_000,
    });
    await run(
      async ({
        input = {},
        name = "v1",
        answers = [],
        challenges = [],
        cancel,
        prelogin = legacy,
        mutate,
        redirect = false,
      } = {}) => {
        const fixture = rawFixture(name);
        const request = { ...setup, ...input };
        const eu = request.server === "cloud-eu";
        const identityHost = eu ? origins[3] : identity;
        const apiHost = eu ? origins[2] : api;
        fixture.token.access_token = syntheticJwt({ iss: identityHost });
        mutate?.(fixture);
        const expected = await derivePasswordAuthentication(
          {
            connectionId: setup.connectionId,
            email: v1Email,
            password: request.password,
            prelogin: { mode: "password", response: prelogin },
          },
          nodeSdk,
        );
        let device;
        const paths = [];
        let attempts = 0;
        mock = async (route, req) => {
          const { origin, pathname } = new URL(req.url());
          paths.push(pathname);
          const headers = req.headers();
          const body = req.postData();
          assert.ok(!headers.cookie && !headers.referer && !body?.includes(request.password));
          assert.ok(
            headers["device-type"] === "2" && headers["bitwarden-client-version"] === "2026.10.1",
          );
          if (pathname === syncPath) {
            assert.ok(req.method() === "GET" && origin === apiHost && body === null);
            assert.ok(headers.authorization === "Bearer " + fixture.token.access_token);
            return route.fulfill({ json: fixture.sync });
          }
          assert.ok(!headers.authorization && req.method() === "POST");
          if (pathname === emailPath) {
            const email = JSON.parse(body);
            assert.ok(origin === apiHost && email.email === v1Email);
            assert.ok(
              email.deviceIdentifier === device &&
                email.masterPasswordHash === expected.data.masterPasswordHash,
            );
            return route.fulfill({ status: 200, body: "" });
          }
          assert.ok(origin === identityHost);
          if (pathname === preloginPath) {
            assert.ok(isDeepStrictEqual(JSON.parse(body), { email: v1Email }));
            return route.fulfill({ json: prelogin });
          }
          assert.ok(pathname === tokenPath);
          const form = new URLSearchParams(body);
          device ??= form.get("deviceIdentifier");
          assert.ok(device && device === form.get("deviceIdentifier"));
          assert.ok(form.get("deviceType") === "2" && form.get("client_id") === "browser");
          assert.ok(form.get("username") === v1Email && form.get("grant_type") === "password");
          assert.ok(form.get("password") === expected.data.masterPasswordHash);
          if (redirect) {
            return route.fulfill({ status: 307, headers: { Location: apiHost + "/redirect" } });
          }
          if (attempts > 0) {
            const reply = answers.filter((answer) => !answer.sendEmail)[attempts - 1];
            if (reply.newDeviceOtp) assert.ok(form.get("newDeviceOtp") === reply.newDeviceOtp);
            else {
              assert.ok(form.get("twoFactorProvider") === String(reply.provider));
              assert.ok(
                form.get("twoFactorToken") === reply.code && form.get("twoFactorRemember") === "0",
              );
            }
          }
          const challenge = challenges[attempts++];
          return challenge
            ? route.fulfill({ status: 400, json: challenge })
            : route.fulfill({ json: fixture.token });
        };
        const result = await tab.evaluate(
          (args) => globalThis.providerProbe(...args),
          [request, answers, cancel],
        );
        mock = undefined;
        assert.deepEqual(events, []);
        return { ...result, device, paths };
      },
    );
    let timeout;
    try {
      await Promise.race([
        Promise.all(closed),
        new Promise((_, reject) => {
          timeout = setTimeout(() => reject(new Error("Provider Worker stayed alive")), 5_000);
        }),
      ]);
    } finally {
      clearTimeout(timeout);
    }
    assert.ok(closed.length > 0 && !tab.workers().length);
    assert.ok(
      await tab.evaluate(
        async () =>
          !localStorage.length &&
          !sessionStorage.length &&
          !(await indexedDB.databases()).length &&
          !(await caches.keys()).length &&
          !document.cookie,
      ),
    );
    assert.deepEqual(events, []);
  } finally {
    try {
      await browser?.close();
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  }
}

test("The local extension enrolls both cloud regions in disposable Workers with pinned SDK keys", () =>
  withProbe(async (probe) => {
    const v1 = await probe();
    assert.deepEqual(v1.paths, [preloginPath, tokenPath, syncPath]);
    assert.ok(v1.result);
    assert.ok(v1.device === v1.result.session.deviceIdentifier);
    assert.ok(isDeepStrictEqual(v1.result.session, admitProviderSession(v1.result.session)));
    await compare("v1", ({ prepared, enrollment }) => {
      assert.ok(isDeepStrictEqual(v1.result.enrollment, enrollment));
      assert.ok(isDeepStrictEqual(v1.result.prepared, JSON.parse(JSON.stringify(prepared))));
    });
    const v2 = await probe({
      input: { server: "cloud-eu", userId: undefined },
      name: "v2",
      prelogin: {
        kdfSettings: { kdfType: 1, iterations: 6, memory: 32, parallelism: 4 },
        salt: "Synthetic",
      },
    });
    assert.deepEqual(v2.paths, [preloginPath, tokenPath, syncPath]);
    assert.ok(v2.result && v2.device !== v1.device);
    const { session, enrollment, prepared } = v2.result;
    assert.ok(session.profile.environment.region === "eu" && session.userId === accountUserId);
    assert.ok(session.minimumSecurityVersion === enrollment.metadata.securityVersion);
    assert.ok(session.minimumSecurityVersion === prepared.minimumSecurityVersion);
    await compare("v2", (local) => {
      assert.ok(enrollment.userKey === local.enrollment.userKey);
    });
  }));

test("The owner chooses a manual second factor and explicitly requests email delivery", () =>
  withProbe(async (probe) => {
    const prompt = { kind: "mfa-required", providers: [0, 1] };
    const device = { kind: "new-device-verification-required" };
    const email = await probe({
      answers: [{ sendEmail: true }, { provider: 1, code: "123456" }],
      challenges: [mfa],
    });
    assert.deepEqual(email.paths, [preloginPath, tokenPath, emailPath, tokenPath, syncPath]);
    assert.ok(isDeepStrictEqual(email.challenges, [prompt, prompt]) && email.result);
    const otp = await probe({
      answers: [{ provider: 0, code: "654321" }, { newDeviceOtp: "234567" }],
      challenges: [mfa, newDevice],
    });
    assert.deepEqual(otp.paths, [preloginPath, tokenPath, tokenPath, tokenPath, syncPath]);
    assert.ok(isDeepStrictEqual(otp.challenges, [prompt, device]) && otp.result);
  }));

test("Enrollment and subsequent reads agree on the order of login and unsupported item IDs", () =>
  withProbe(async (probe) => {
    let sync;
    const omitted = [5, 6, 7, 8, 99].map((type) => ({ id: crypto.randomUUID(), type }));
    const first = await probe({
      name: "multiple",
      mutate(raw) {
        raw.sync.ciphers.unshift(...omitted);
        sync = raw.sync;
      },
    });
    assert.ok(first.result);
    const { prepared, session } = first.result;
    assert.equal(prepared.ciphers.length, 2);
    assert.ok(
      isDeepStrictEqual(
        prepared.unavailableItems,
        omitted
          .map((item) => item.id)
          .sort()
          .map((itemId) => ({ itemId, reason: "unsupported-cipher-type" })),
      ),
    );
    sync.ciphers.reverse();
    const refreshed = await refreshProvider(session, { fetch: async () => Response.json(sync) });
    assert.ok(JSON.stringify(refreshed.prepared) === JSON.stringify(prepared));
  }));

test("Enrollment rejects unsafe inputs, unexpected challenges and inconsistent provider responses", () =>
  withProbe(async (probe) => {
    const reject = async (options, paths) => {
      const outcome = await probe(options);
      assert.ok(outcome.rejected && !outcome.result);
      assert.deepEqual(outcome.paths, paths);
    };
    const attempted = [preloginPath, tokenPath];
    const synced = [...attempted, syncPath];
    await reject({ cancel: "before" }, []);
    await reject({ input: { server: "https://untrusted.example.test" } }, []);
    await reject({ input: { vaultwardenOrigin: "https://untrusted.example.test" } }, []);
    await reject({ prelogin: { kdf: 0, kdfIterations: 1 } }, [preloginPath]);
    await reject({ redirect: true }, attempted);
    await reject({ cancel: "challenge", challenges: [mfa] }, attempted);
    await reject({ challenges: [mfa], answers: [{ provider: 7, code: "123456" }] }, attempted);
    await reject({ challenges: [mfa], answers: [{ provider: 0, code: "bad" }] }, attempted);
    await reject(
      { challenges: [mfa], answers: [{ sendEmail: true, recipient: v1Email }] },
      attempted,
    );
    await reject(
      { challenges: [mfa], answers: [{ sendEmail: true, provider: 1, code: "123456" }] },
      attempted,
    );
    await reject(
      {
        challenges: [
          { error: "invalid_grant", TwoFactorProviders: [0], TwoFactorProviders2: { 0: null } },
        ],
        answers: [{ sendEmail: true }],
      },
      attempted,
    );
    await reject({ challenges: [mfa], answers: [{ sendEmail: true }, { sendEmail: true }] }, [
      ...attempted,
      emailPath,
    ]);
    await reject({ challenges: [{ error: "invalid_grant", TwoFactorProviders: [7] }] }, attempted);
    await reject({ challenges: [{ ...mfa, unexpectedChallenge: "unsupported" }] }, attempted);
    await reject(
      { challenges: [{ error: "invalid_grant", SsoOrganizationIdentifier: "unsupported" }] },
      attempted,
    );
    await reject(
      { challenges: [newDevice], answers: [{ provider: 0, code: "123456" }] },
      attempted,
    );
    await reject(
      {
        mutate: (raw) => {
          delete raw.token.refresh_token;
        },
      },
      attempted,
    );
    await reject(
      {
        mutate: (raw) => {
          raw.token.access_token = syntheticJwt({ iss: origins[3] });
        },
      },
      attempted,
    );
    await reject(
      {
        mutate: (raw) => {
          raw.token.access_token = syntheticJwt({ sub: crypto.randomUUID() });
        },
      },
      attempted,
    );
    await reject(
      {
        mutate: (raw) => {
          raw.sync.profile.id = crypto.randomUUID();
        },
      },
      synced,
    );
    await reject(
      {
        mutate: (raw) => {
          raw.sync.ciphers[0].partialData = "unavailable";
        },
      },
      synced,
    );
    await reject({ input: { password: crypto.randomUUID() } }, synced);
  }));
