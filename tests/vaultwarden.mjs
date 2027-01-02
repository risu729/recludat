// Local compatibility test. Every request runs in a disposable, offline container.
// The server never receives the test master password or an external connection.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { nodeSdk } from "pateat/packages/bitwarden/src/__fixtures__/node-sdk";
import { accountPublicKey } from "pateat/packages/bitwarden/src/__fixtures__/account-generated";
import { v1PrivateKey, v1Password } from "pateat/packages/bitwarden/src/__fixtures__/crypto";
import { createBitwardenAccountMapper } from "pateat/packages/bitwarden/src/account";
import { parsePasswordTokenOutcome } from "pateat/packages/bitwarden/src/auth-models";
import { derivePasswordAuthentication } from "pateat/packages/bitwarden/src/auth-crypto";
import { nodeSdk as currentSdk } from "../packages/provider/src/__fixtures__/node-sdk";
import { rawFixture, requireOk, prepare } from "./fixtures.mjs";
import { localAccount } from "./local.mjs";
import { connectionId } from "../workers/ticket.mjs";

// renovate: datasource=docker depName=vaultwarden/server
const image =
  "vaultwarden/server:1.38.0-alpine@sha256:2a74f1a9c84a5c51a516e506628b0ceadc4b86d59612857a724f4a0f91aa9707";
const baseUrl = "http://127.0.0.1:8080";
const email = "comparison@example.test";
const profile = { connectionId, environment: { kind: "self-hosted", baseUrl } };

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

// Vaultwarden 1.38.0 accepts no fewer for a new account.
const kdfIterations = 600_000;

// The keys of the public V1 fixture, whose items can then be stored unchanged.
function registerV1(send, emailVerificationToken, masterPasswordHash, key) {
  send("/identity/accounts/register/finish", {
    email,
    emailVerificationToken,
    masterPasswordHash,
    key: nodeSdk.PureCrypto.encrypt_user_key_with_master_password(key, v1Password, email, {
      pBKDF2: { iterations: kdfIterations },
    }),
    kdf: 0,
    kdfIterations,
    keys: { publicKey: accountPublicKey, encryptedPrivateKey: v1PrivateKey },
  });
}

// The SDK's own registration makes the keys of a V2 account, as the web vault
// of Vaultwarden 1.38.0 does. Its only request goes to the offline server.
async function registerV2(send, emailVerificationToken) {
  const { ManagedSettingsClient, PasswordManagerClient } = currentSdk;
  const { fetch } = globalThis;
  globalThis.fetch = async (request) => {
    const { origin, pathname } = new URL(request.url);
    assert.ok(origin === baseUrl && pathname === "/identity/accounts/register/finish");
    const response = Response.json(send(pathname, await request.json()));
    // The SDK reads the address of the response, which a made one leaves empty.
    return Object.defineProperty(response, "url", { value: request.url });
  };
  try {
    using client = new PasswordManagerClient(
      { get_access_token: async () => undefined },
      { identityUrl: baseUrl + "/identity", apiUrl: baseUrl + "/api" },
      new ManagedSettingsClient(),
    );
    const { user_key } = await client
      .auth()
      .registration()
      .post_keys_for_user_password_registration({
        email,
        salt: email,
        master_password: v1Password,
        email_verification_token: emailVerificationToken,
      });
    return Uint8Array.fromBase64(user_key);
  } finally {
    globalThis.fetch = fetch;
  }
}

// Encrypt every value of an item again for another user key.
function rewrap(value, from, to) {
  if (typeof value === "string" && value.startsWith("2.")) {
    const text = nodeSdk.PureCrypto.symmetric_decrypt_string(value, from);
    return currentSdk.PureCrypto.symmetric_encrypt_string(text, to);
  }
  if (Array.isArray(value)) return value.map((entry) => rewrap(entry, from, to));
  if (value === null || typeof value !== "object") return value;
  return Object.fromEntries(
    Object.entries(value).map(([name, entry]) => [name, rewrap(entry, from, to)]),
  );
}

async function seed(send, accountVersion = "v1") {
  // Only the unauthenticated readiness probe may retry.
  send("/alive");
  const fixture = rawFixture("uri-totp");
  const known = await localAccount(prepare(fixture), nodeSdk);
  const key = Uint8Array.fromBase64(known.material.userKey);
  known.close();
  const prelogin = { mode: "legacy", response: { kdf: 0, kdfIterations } };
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
  let original = fixture.sync.ciphers[0];
  if (accountVersion === "v2") {
    const current = await registerV2(send, emailVerificationToken);
    original = rewrap(original, key, current);
    current.fill(0);
  } else registerV1(send, emailVerificationToken, masterPasswordHash, key);
  key.fill(0);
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

export { baseUrl, email, mapAccount, personalItem, seed, start };
