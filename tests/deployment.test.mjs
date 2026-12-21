import assert from "node:assert/strict";
import test from "node:test";
import { checkDeployment } from "../scripts/deployment.mjs";

const account = "a".repeat(32);
const id = "12345678-1234-1234-1234-123456789abc";
const active = { version_id: id, percentage: 100 };
const deployment = {
  id: "87654321-abcd-1234-abcd-123456789abc",
  strategy: "percentage",
  versions: [active],
};
const keys = ["PROTECTION_KEY"];
const secret = (name) => ({ type: "secret_text", name });

function fixture(change) {
  const paths = [];
  const request = async (url, options) => {
    assert.equal(options.method, "GET");
    assert.equal(options.redirect, "error");
    assert.equal(options.headers.Authorization, "Bearer synthetic");
    assert.ok(options.signal instanceof AbortSignal);
    const resource = url.endsWith("/versions/latest") ? "workers" : "scripts";
    const prefix =
      "https://api.cloudflare.com/client/v4/accounts/" +
      account +
      "/workers/" +
      resource +
      "/recludat-";
    assert.ok(url.startsWith(prefix));
    const worker = url.slice(prefix.length).split("/")[0];
    const path = url.slice(prefix.length + worker.length);
    paths.push([worker, path]);
    const endpoints = {
      "/versions/latest": {
        id,
        bindings: [
          {
            type: "service",
            name: worker === "vault" ? "PROVIDER" : "INGEST",
            service: worker === "vault" ? "recludat-sync" : "recludat-vault",
            entrypoint: worker === "vault" ? "Refresh" : "SyncIngress",
            environment: "production",
          },
          ...keys.map(secret),
        ],
        exports: {
          [worker === "vault" ? "VaultState" : "SyncState"]: {
            type: "durable-object",
            storage: "sqlite",
            state: "created",
          },
        },
      },
      "/subdomain": { enabled: false, previews_enabled: false },
      "/versions?per_page=1": { items: [{ id }] },
      ["/versions/" + id]: {
        id,
        resources: {
          bindings: [{ type: "service", name: "SERVICE" }, ...keys.map(secret)],
        },
      },
      "/deployments?per_page=1": { deployments: [deployment] },
    };
    const body = { success: true, result: endpoints[path] };
    if (path !== "/versions?per_page=1") body.errors = [];
    if (worker === "sync") change?.(body, path);
    return Response.json(body);
  };
  return { paths, request };
}

test("Deployment verifies both private configurations before the first upload", async () => {
  const { request, paths } = fixture();
  await checkDeployment(account, "synthetic", request);
  assert.deepEqual(
    paths,
    ["vault", "sync"].flatMap((name) =>
      [
        "/subdomain",
        "/versions?per_page=1",
        "/versions/" + id,
        "/versions/latest",
        "/deployments?per_page=1",
      ].map((path) => [name, path]),
    ),
  );
});

test("Before and after release, private services and SQLite exports must match the build", async () => {
  for (const alter of [
    (v) => {
      v.id = "different";
    },
    (v) => {
      v.bindings.shift();
    },
    (v) => {
      v.bindings.pop();
    },
    (v) => {
      v.bindings[0].environment = "test";
    },
    (v) => {
      v.bindings[0].entrypoint = "other";
    },
    (v) => {
      v.bindings[0].service = "other";
    },
    (v) => {
      v.exports.SyncState.state = "expecting-transfer";
    },
    (v) => {
      v.exports.SyncState.storage = "kv";
    },
  ]) {
    const { request } = fixture((body, path) => {
      if (path === "/versions/latest") alter(body.result);
    });
    await assert.rejects(checkDeployment(account, "synthetic", request), /configuration for sync/u);
  }
});

test("The active deployment and version must match the action outputs at each stage", async () => {
  const release = { version: id, deployment: deployment.id };
  const { request, paths } = fixture();
  await checkDeployment(account, "synthetic", request, { vault: release }, true);
  assert.ok(paths.every(([worker]) => worker === "vault"));
  await checkDeployment(account, "synthetic", request, { vault: release, sync: release });
  for (const wrong of [
    undefined,
    {},
    { ...release, version: "" },
    { ...release, deployment: id },
  ]) {
    await assert.rejects(
      checkDeployment(account, "synthetic", request, { vault: release, sync: wrong }),
      /release for sync/u,
    );
    await assert.rejects(
      checkDeployment(account, "synthetic", request, { vault: wrong }, true),
      /release for vault/u,
    );
  }
});

test("Missing, unexpected, duplicate and mistyped inherited secrets prevent deployment", async () => {
  for (const bindings of [
    [],
    keys.map(secret).concat(secret("unexpected")),
    [secret("UNRELATED")],
    [...keys.map(secret), { name: keys[0], type: "plain_text" }],
    [...keys.map(secret), null],
    [{ name: keys[0], type: "plain_text" }],
  ]) {
    const { request } = fixture(({ result }, path) => {
      if (path === "/versions/" + id) result.resources.bindings = bindings;
    });
    await assert.rejects(checkDeployment(account, "synthetic", request), /bindings for sync/u);
  }
});

test("Unverified ingress, stale uploads, partial deployments and malformed metadata stop the release", async () => {
  for (const [target, response] of [
    ["/subdomain", { enabled: true, previews_enabled: false }],
    ["/subdomain", { enabled: false, previews_enabled: true }],
    ["/subdomain", { enabled: false }],
    ["/versions?per_page=1", { items: [] }],
    ["/versions?per_page=1", { items: [{ id: "../other" }] }],
    ["/versions/" + id, { id: "other", resources: { bindings: keys.map(secret) } }],
    ["/deployments?per_page=1", { deployments: [] }],
    ["/deployments?per_page=1", { deployments: [{ ...deployment, id: "invalid" }] }],
    ["/deployments?per_page=1", { deployments: [{ ...deployment, strategy: "unknown" }] }],
    [
      "/deployments?per_page=1",
      { deployments: [{ ...deployment, versions: [{ ...active, percentage: 99 }] }] },
    ],
    ["/deployments?per_page=1", { deployments: [{ ...deployment, versions: [active, active] }] }],
    [
      "/deployments?per_page=1",
      { deployments: [{ ...deployment, versions: [{ ...active, version_id: "old" }] }] },
    ],
  ]) {
    const { request } = fixture((body, path) => {
      if (path === target) body.result = response;
    });
    await assert.rejects(checkDeployment(account, "synthetic", request), /for sync/u);
  }
});

test("Deployment stops on unreadable metadata without forwarding diagnostics or following redirects", async () => {
  for (const request of [
    () => {
      throw new Error("private details");
    },
    () => new Response("private details", { status: 403 }),
    () => new Response("private details"),
    () => Response.json({ success: false, result: "private details" }),
    () => Response.json({ success: true, result: {} }, { status: 206 }),
    () => Response.json({ success: true, result: {}, errors: ["private details"] }),
  ]) {
    await assert.rejects(checkDeployment(account, "synthetic", request), {
      message: "Unavailable deployment metadata for vault",
    });
  }
  const { request, paths } = fixture();
  await assert.rejects(checkDeployment("wrong", "synthetic", request), /configuration/u);
  await assert.rejects(checkDeployment(account, "", request), /configuration/u);
  assert.equal(paths.length, 0);
});
