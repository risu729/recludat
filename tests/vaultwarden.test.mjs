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
import { createClient } from "../packages/client/src/index.ts";
import { makeBackend, setupSnapshot, password, unavailable } from "./managed.mjs";
import {
  checkVaultwardenEnrollment,
  vaultwardenOrigin,
} from "./enrollment-provider-vaultwarden.mjs";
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

function start(domain = baseUrl) {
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
    "DOMAIN=" + domain,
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
  const request = (path, { method, headers, body }) => {
    const config = [];
    for (const [name, value] of new Headers(headers)) {
      if (
        [
          "accept",
          "content-type",
          "authorization",
          "origin",
          "device-type",
          "bitwarden-client-version",
          "bitwarden-client-name",
          "access-control-request-method",
          "access-control-request-headers",
        ].includes(name)
      )
        config.push("header = " + JSON.stringify(name + ": " + value));
    }
    if (body) config.push("data-binary = " + JSON.stringify(body));
    const result = docker(
      [
        "exec",
        "-i",
        id,
        "curl",
        "-q",
        "--config",
        "-",
        "--silent",
        "--max-time",
        "20",
        ...(method === "GET" && path === "/alive"
          ? ["--retry", "10", "--retry-connrefused", "--retry-delay", "1"]
          : []),
        "--request",
        method,
        "--include",
        baseUrl + path,
      ],
      config.join("\n") + "\n",
    );
    const split = result.indexOf("\r\n\r\n");
    if (split < 0) throw new Error("Missing server headers");
    const [statusLine, ...lines] = result.slice(0, split).split("\r\n");
    const responseHeaders = {};
    for (const line of lines) {
      const colon = line.indexOf(":");
      const name = line.slice(0, colon).toLowerCase();
      if (name === "content-type" || name.startsWith("access-control-"))
        responseHeaders[name] = line.slice(colon + 1).trim();
    }
    return {
      status: Number(statusLine.split(" ")[1]),
      headers: responseHeaders,
      body: result.slice(split + 4),
    };
  };
  const send = (path, payload, token, method = payload ? "POST" : "GET") => {
    const form = payload instanceof URLSearchParams;
    const { status: code, body: raw } = request(path, {
      method,
      headers: {
        Accept: "application/json",
        "Bitwarden-Client-Version": "2026.10.1",
        "Bitwarden-Client-Name": "browser",
        "Content-Type": form ? "application/x-www-form-urlencoded" : "application/json",
        ...(token ? { Authorization: "Bearer " + token } : {}),
      },
      body: form ? payload.toString() : JSON.stringify(payload),
    });
    if (code < 200 || code >= 300)
      throw new Error(method + " " + path.split("/").slice(0, 4).join("/") + " returned " + code);
    if (!raw) return null;
    try {
      return JSON.parse(raw);
    } catch {
      throw new Error("Expected a JSON response");
    }
  };
  return { send, request, stop: () => docker(["stop", "--time=2", id]) };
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

async function seed(send) {
  // Only the unauthenticated readiness probe may retry.
  send("/alive");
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
  return { token, input, created };
}

async function personalItem(t) {
  const server = start();
  t.after(server.stop);
  const { token, input, created } = await seed(server.send);
  const call = (path, body, method) => server.send(path, body, token.access_token, method);
  const target = "/api/ciphers/" + created.id;
  const read = () => call("/api/sync").ciphers.find((item) => item.id === created.id);
  const put = (path, body) => call(path, body, "PUT");
  return { input, target, read, call, put };
}

test("Vaultwarden preserves only the history supplied with a full replacement", async (t) => {
  const { input, target, read, put } = await personalItem(t);
  const original = read();
  assert.ok(
    original.login.password &&
      new Set([input.name, original.login.password, legacyUsername]).size === 3,
  );
  const previous = { password: input.name, lastUsedDate: "2024-01-30T17:55:36.150000Z" };
  const fields = [{ type: 1, name: input.name, value: legacyUsername, linkedId: null }];
  const stored = { ...input, fields, passwordHistory: [previous] };
  put(target, { ...stored, lastKnownRevisionDate: original.revisionDate });
  const before = read();
  assert.ok(before.fields[0].value === legacyUsername && before.passwordHistory.length === 1);

  // Exercise server persistence only. An official client can build its own history.
  const change = {
    ...stored,
    fields: [{ ...fields[0], value: input.name }],
    login: { ...input.login, password: legacyUsername },
  };
  put(target, { ...change, lastKnownRevisionDate: before.revisionDate });
  const updated = read();
  assert.ok(updated.login.password === legacyUsername && updated.fields[0].value === input.name);
  assert.ok(
    updated.passwordHistory.length === 1 &&
      updated.passwordHistory[0].password === previous.password &&
      updated.passwordHistory[0].lastUsedDate === previous.lastUsedDate,
  );
  const notesEdit = { ...change, notes: input.name, lastKnownRevisionDate: updated.revisionDate };
  delete notesEdit.passwordHistory;
  put(target, notesEdit);
  const after = read();
  assert.ok(after.notes === input.name && after.passwordHistory.length === 0);
});

test("Vaultwarden moves and archives can be lost despite a matching item revision", async (t) => {
  const { input, target, read, call, put } = await personalItem(t);
  const { id: folderId } = call("/api/folders", { name: input.name });
  const before = read();
  const ids = [before.id];
  const revision = call("/api/accounts/revision-date");
  put("/api/ciphers/move", { ids, folderId });
  const moved = read();
  assert.ok(moved.folderId === folderId && moved.revisionDate === before.revisionDate);
  const movedRevision = call("/api/accounts/revision-date");
  assert.ok(movedRevision > revision);
  put(target + "/archive");
  const archived = read();
  assert.ok(
    archived.archivedDate &&
      archived.folderId === folderId &&
      archived.revisionDate === before.revisionDate,
  );
  assert.ok(call("/api/accounts/revision-date") > movedRevision);

  put(target, {
    ...input,
    folderId: before.folderId,
    archivedDate: before.archivedDate,
    notes: input.name,
    lastKnownRevisionDate: before.revisionDate,
  });
  const after = read();
  assert.ok(after.notes === input.name && !after.folderId && !after.archivedDate);

  // An error is not evidence that every member of a batch was left alone.
  assert.throws(
    () => put("/api/ciphers/move", { ids: [before.id, randomUUID()], folderId }),
    /returned 400$/u,
  );
  assert.ok(read().folderId === folderId);
  put(target + "/archive");
  const archiveDate = read().archivedDate;
  put(target + "/delete");
  const trashed = read();
  assert.ok(
    archiveDate &&
      trashed.deletedDate &&
      trashed.archivedDate === archiveDate &&
      trashed.folderId === folderId,
  );
  put(target + "/restore");
  const restored = read();
  assert.ok(
    !restored.deletedDate &&
      restored.archivedDate === archiveDate &&
      restored.folderId === folderId,
  );
});

test("The owner browser enrolls a pinned Vaultwarden session and Sync refreshes it", async (t) => {
  const server = start(vaultwardenOrigin);
  t.after(server.stop);
  const { created } = await seed(server.send);
  await checkVaultwardenEnrollment(server.request, {
    email,
    password: v1Password,
    itemId: created.id,
  });
});

test("Vaultwarden accepts synthetic creation, encrypted update and a new managed selection", async (t) => {
  const server = start();
  t.after(server.stop);
  const { send } = server;
  const { token, input, created } = await seed(send);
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
