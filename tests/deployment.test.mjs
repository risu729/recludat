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
const mcp = ["MCP_HOST", "ACCESS_ISSUER", "ACCESS_AUDIENCE", "ENROLL_AUDIENCE", "OWNER_SUBJECT"];
const secret = (name) => ({ type: "secret_text", name });

function fixture(change) {
  const paths = [];
  const request = async (url, options) => {
    assert.equal(options.method, "GET");
    assert.equal(options.redirect, "error");
    assert.equal(options.headers.Authorization, "Bearer synthetic");
    assert.ok(options.signal instanceof AbortSignal);
    const prefix =
      "https://api.cloudflare.com/client/v4/accounts/" + account + "/workers/scripts/recludat-";
    assert.ok(url.startsWith(prefix));
    const worker = url.slice(prefix.length).split("/")[0];
    const path = url.slice(prefix.length + worker.length);
    paths.push([worker, path]);
    const endpoints = {
      "/subdomain": { enabled: false, previews_enabled: false },
      "/versions?per_page=1": { items: [{ id }] },
      ["/versions/" + id]: {
        id,
        resources: {
          bindings: [
            { type: "service", name: "SERVICE" },
            ...(worker === "mcp" ? mcp : ["PROTECTION_KEY"]).map(secret),
          ],
        },
      },
      "/deployments?per_page=1": { deployments: [deployment] },
    };
    const body = { success: true, result: endpoints[path] };
    if (path !== "/versions?per_page=1") body.errors = [];
    if (worker === "mcp") change?.(body, path);
    return Response.json(body);
  };
  return { paths, request };
}

test("Deployment verifies all three private configurations before the first upload", async () => {
  const { request, paths } = fixture();
  await checkDeployment(account, "synthetic", request);
  assert.deepEqual(
    paths,
    ["vault", "sync", "mcp"].flatMap((name) =>
      ["/subdomain", "/versions?per_page=1", "/versions/" + id, "/deployments?per_page=1"].map(
        (path) => [name, path],
      ),
    ),
  );
});

test("Missing, unexpected, duplicate and mistyped inherited secrets prevent deployment", async () => {
  for (const bindings of [
    [],
    mcp.slice(1).map(secret),
    mcp.map(secret).concat(secret("unexpected")),
    [...mcp.slice(1).map(secret), secret("OWNER_SUBJECT")],
    [...mcp.map(secret), { name: mcp[0], type: "plain_text" }],
    [...mcp.map(secret), null],
    [...mcp.slice(1).map(secret), { name: mcp[0], type: "plain_text" }],
  ]) {
    const { request } = fixture(({ result }, path) => {
      if (path === "/versions/" + id) result.resources.bindings = bindings;
    });
    await assert.rejects(checkDeployment(account, "synthetic", request), /bindings for mcp/u);
  }
});

test("Unverified ingress, stale uploads, partial deployments and malformed metadata stop the release", async () => {
  for (const [target, response] of [
    ["/subdomain", { enabled: true, previews_enabled: false }],
    ["/subdomain", { enabled: false, previews_enabled: true }],
    ["/subdomain", { enabled: false }],
    ["/versions?per_page=1", { items: [] }],
    ["/versions?per_page=1", { items: [{ id: "../other" }] }],
    ["/versions/" + id, { id: "other", resources: { bindings: mcp.map(secret) } }],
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
    await assert.rejects(checkDeployment(account, "synthetic", request), /for mcp/u);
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
