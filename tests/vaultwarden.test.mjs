// Local compatibility test. Every request runs in a disposable, offline container.
// The server never receives the test master password or an external connection.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { nodeSdk } from "pateat/packages/bitwarden/src/__fixtures__/node-sdk";
import { accountPublicKey } from "pateat/packages/bitwarden/src/__fixtures__/account-generated";
import {
  v1PrivateKey,
  v1Password,
  v1Kdf,
  legacyUsername,
} from "pateat/packages/bitwarden/src/__fixtures__/crypto";
import { createBitwardenAccountMapper } from "pateat/packages/bitwarden/src/account";
import { parsePasswordTokenOutcome } from "pateat/packages/bitwarden/src/auth-models";
import { derivePasswordAuthentication } from "pateat/packages/bitwarden/src/auth-crypto";
import { rawFixture, requireOk, now, prepare, page } from "./fixtures.mjs";
import { localAccount, localCandidates, localValue } from "./local.mjs";
import { restore } from "./setup.mjs";
import { createClient } from "../client/connection.mjs";
import { makeBackend, setupSnapshot, password, unavailable } from "./managed.mjs";
import { isTotpSeed } from "pateat/packages/bitwarden/src/totp";

// renovate: datasource=docker depName=vaultwarden/server
const image =
  "vaultwarden/server:1.37.5-alpine@sha256:bbe684a02d6b0db54256ff88eac9754f4519284a7b26314afc241fd7d0918191";
const baseUrl = "http://127.0.0.1:8080";
const email = "comparison@example.test";
const profile = { connectionId: "local-test", environment: { kind: "self-hosted", baseUrl } };

function docker(args, input) {
  try {
    return execFileSync("docker", args, {
      input,
      encoding: "utf8",
      stdio: ["pipe", "pipe", "pipe"],
      timeout: 120000,
    });
  } catch {
    // Docker or curl failures can carry request and response bodies.
    throw new Error("Isolated Vaultwarden test command failed");
  }
}

function start() {
  const id = docker([
    "run",
    "--detach",
    "--rm",
    "--network=none",
    "--read-only",
    "--tmpfs",
    "/data:rw,noexec,nosuid",
    "--tmpfs",
    "/tmp:rw,noexec,nosuid",
    "--cap-drop=ALL",
    "--security-opt=no-new-privileges",
    "--env",
    "DOMAIN=" + baseUrl,
    "--env",
    "ROCKET_ADDRESS=127.0.0.1",
    "--env",
    "ROCKET_PORT=8080",
    "--env",
    "WEB_VAULT_ENABLED=false",
    "--env",
    "LOG_LEVEL=off",
    "--entrypoint",
    "/vaultwarden",
    image,
  ]).trim();
  assert.match(id, /^[0-9a-f]{64}$/u);
  const send = (path, payload, token, method = payload ? "POST" : "GET") => {
    const form = payload instanceof URLSearchParams;
    const body = form ? payload.toString() : JSON.stringify(payload);
    const config = [
      'header = "Accept: application/json"',
      'header = "Bitwarden-Client-Version: 2026.10.1"',
      'header = "Bitwarden-Client-Name: browser"',
      "header = " +
        JSON.stringify(
          "Content-Type: " + (form ? "application/x-www-form-urlencoded" : "application/json"),
        ),
    ];
    if (token) config.push("header = " + JSON.stringify("Authorization: Bearer " + token));
    if (body) config.push("data-binary = " + JSON.stringify(body));
    const result = docker(
      [
        "exec",
        "-i",
        id,
        "curl",
        "--config",
        "-",
        "--silent",
        "--max-time",
        "20",
        "--retry",
        "10",
        "--retry-connrefused",
        "--retry-delay",
        "1",
        "--request",
        method,
        "--write-out",
        "\\n%{response_code}",
        baseUrl + path,
      ],
      config.join("\n") + "\n",
    );
    const code = Number(result.slice(-3));
    if (code < 200 || code >= 300)
      throw new Error(method + " " + path.split("/").slice(0, 4).join("/") + " returned " + code);
    const raw = result.slice(0, -4);
    if (!raw) return null;
    try {
      return JSON.parse(raw);
    } catch {
      throw new Error("Expected a JSON response");
    }
  };
  return { send, stop: () => docker(["stop", "--time=2", id]) };
}

function mapAccount(token, sync) {
  const mapper = requireOk(
    createBitwardenAccountMapper(
      profile,
      { kind: "bootstrap", email },
      { nowSeconds: () => Math.floor(Date.now() / 1000) },
    ),
  );
  const authenticated = parsePasswordTokenOutcome(token, 200);
  const parsed = mapper.map({ connectionId: profile.connectionId, authenticated, sync });
  if (!parsed.ok) throw new Error("Pateat rejected the sync response: " + parsed.error.code);
  return parsed.data;
}

test("Vaultwarden accepts synthetic creation, encrypted update and a new managed selection", async (t) => {
  const server = start();
  t.after(server.stop);
  const { send } = server;
  const fixture = rawFixture("uri-totp");
  const known = await localAccount(prepare(fixture), nodeSdk);
  const key = Uint8Array.fromBase64(known.material.userKey);
  known.close();
  const wrapped = nodeSdk.PureCrypto.encrypt_user_key_with_master_password(
    key,
    v1Password,
    email,
    v1Kdf,
  );
  key.fill(0);
  const prelogin = { mode: "legacy", response: { kdf: 0, kdfIterations: 100000 } };
  const { masterPasswordHash } = requireOk(
    await derivePasswordAuthentication(
      {
        connectionId: profile.connectionId,
        email,
        password: v1Password,
        prelogin,
      },
      nodeSdk,
    ),
  );
  const emailVerificationToken = send("/identity/accounts/register/send-verification-email", {
    email,
    name: "Synthetic",
  });
  send("/identity/accounts/register/finish", {
    email,
    emailVerificationToken,
    masterPasswordHash,
    key: wrapped,
    kdf: 0,
    kdfIterations: 100000,
    keys: { publicKey: accountPublicKey, encryptedPrivateKey: v1PrivateKey },
  });
  const token = send(
    "/identity/connect/token",
    new URLSearchParams({
      grant_type: "password",
      client_id: "browser",
      scope: "api offline_access",
      username: email,
      password: masterPasswordHash,
      deviceIdentifier: randomUUID(),
      deviceType: "3",
      deviceName: "Synthetic",
    }),
  );
  const original = fixture.sync.ciphers[0];
  const empty = send("/api/sync", undefined, token.access_token);
  assert.equal(empty.ciphers.length, 0);
  const input = {
    encryptedFor: empty.profile.id,
    type: original.type,
    name: original.name,
    login: original.login,
    fields: original.fields,
    favorite: false,
    reprompt: 0,
  };
  const created = send("/api/ciphers", input, token.access_token);
  const data = mapAccount(token, send("/api/sync", undefined, token.access_token));
  assert.equal(data.ciphers.length, 1);
  const local = await localAccount(data, nodeSdk);
  t.after(local.close);
  const enrollment = { ...local.material, email, profile: data.binding.profile };
  const remote = await restore(data, enrollment);
  t.after(remote.close);
  assert.deepEqual(localCandidates(local.items, data, page), [created.id]);
  assert.equal(remote.items[0].id, created.id);
  for (const slot of ["login.username", "login.password", "login.totp-code"]) {
    const code = slot === "login.totp-code";
    const actual = JSON.parse(await remote.opened.field(created.id, slot, code, now, isTotpSeed));
    assert.deepEqual(actual, localValue(local.items[0], data, slot, code));
  }
  // Keep the same client and extension instance across the generation change.
  let live = await setupSnapshot(data, enrollment, randomUUID());
  assert.equal(await live.stage(), true);
  const client = createClient({ ...live.account, exchange: (...args) => live.send(...args) });
  const { backend } = makeBackend(client, { ...live.account, server: baseUrl });
  async function managedChoice() {
    const { preferred } = await backend.candidates(password);
    assert.equal(preferred?.id, created.id);
    return preferred;
  }
  assert.deepEqual(
    await backend.use(await managedChoice()),
    localValue(local.items[0], data, password.slot),
  );
  const retained = await managedChoice();
  const firstCatalog = await client.catalog();
  const revision = send("/api/accounts/revision-date", undefined, token.access_token);
  // Replace just one encrypted fixture field. This isolated upstream test
  // exercises mapping after an edit. It is not the product's write handler.
  const change = {
    ...input,
    login: { ...input.login, password: legacyUsername },
    lastKnownRevisionDate: created.revisionDate,
  };
  const updated = send("/api/ciphers/" + created.id, change, token.access_token, "PUT");
  assert.equal(updated.id, created.id);
  const nextRevision = send("/api/accounts/revision-date", undefined, token.access_token);
  assert.ok(typeof revision === "number" && nextRevision > revision);
  const changed = mapAccount(token, send("/api/sync", undefined, token.access_token));
  const reopened = await localAccount(changed, nodeSdk);
  t.after(reopened.close);
  assert.equal(reopened.items.length, 1);
  assert.equal(reopened.items[0].login.username, local.items[0].login.username);
  assert.notEqual(reopened.items[0].login.password, local.items[0].login.password);
  assert.deepEqual(
    localValue(reopened.items[0], changed, "login.totp-code", true),
    localValue(local.items[0], data, "login.totp-code", true),
  );
  live.record.active = false;
  const next = await setupSnapshot(changed, enrollment, randomUUID());
  assert.equal(await next.stage(), true);
  live = next;
  assert.deepEqual(await backend.use(retained), unavailable);
  await assert.rejects(client.field(firstCatalog, created.id, password.slot, false));
  assert.deepEqual(
    await backend.use(await managedChoice()),
    localValue(reopened.items[0], changed, password.slot),
  );
});
