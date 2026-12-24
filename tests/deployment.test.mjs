import assert from "node:assert/strict";
import {
  closeSync,
  existsSync,
  fstatSync,
  mkdtempSync,
  openSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { checkDeployment } from "../scripts/deployment.mjs";
import { firstRelease } from "../scripts/first-release.mjs";

const account = "a".repeat(32);
const host = "mcp.example.test";
const id = "12345678-1234-1234-1234-123456789abc";
const active = { version_id: id, percentage: 100 };
const deployment = {
  id: "87654321-abcd-1234-abcd-123456789abc",
  strategy: "percentage",
  versions: [active],
};
const keys = ["PROTECTION_KEY"];
const secret = (name) => ({ type: "secret_text", name });

const mcp = ["MCP_HOST", "ACCESS_ISSUER", "ACCESS_AUDIENCE", "ENROLL_AUDIENCE", "OWNER_SUBJECT"];
function managementBindings() {
  const service = (name, target, entrypoint) => ({
    name,
    type: "service",
    service: "recludat-" + target,
    entrypoint,
    environment: "production",
  });
  return [
    service("OWNER_SYNC", "sync", "Enrollment"),
    service("OWNER_VAULT", "vault", "Enrollment"),
    service("MANAGEMENT", "vault", "Management"),
    { name: "ASSETS", type: "assets" },
    ...mcp.map(secret),
    service("CHANGES", "vault", "Changes"),
  ];
}

function fixture(change, target = "sync") {
  const paths = [];
  const request = async (url, options) => {
    assert.equal(options.method, "GET");
    assert.equal(options.redirect, "error");
    assert.equal(options.headers.Authorization, "Bearer synthetic");
    assert.ok(options.signal instanceof AbortSignal);
    const resource = /\/versions\/latest$|\/recludat-[a-z]+$/u.test(url) ? "workers" : "scripts";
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
      "": { references: { domains: worker === "mcp" ? [{ hostname: host }] : [] } },
      "/versions/latest":
        worker === "mcp"
          ? { id, bindings: managementBindings() }
          : {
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
          bindings:
            worker === "mcp"
              ? managementBindings()
              : [{ type: "service", name: "SERVICE" }, ...keys.map(secret)],
        },
      },
      "/deployments?per_page=1": { deployments: [deployment] },
    };
    const body = { success: true, result: endpoints[path] };
    if (path !== "/versions?per_page=1") body.errors = [];
    if (worker === target) change?.(body, path);
    return Response.json(body);
  };
  return { paths, request };
}

test("Deployment verifies all three configurations before the first upload", async () => {
  const { request, paths } = fixture();
  await checkDeployment(account, "synthetic", host, request);
  assert.deepEqual(
    paths,
    ["vault", "sync", "mcp"].flatMap((name) =>
      [
        "/subdomain",
        "",
        "/deployments?per_page=1",
        "/versions?per_page=1",
        "/versions/" + id,
        "/versions/latest",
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
    await assert.rejects(
      checkDeployment(account, "synthetic", host, request),
      /configuration for sync/u,
    );
  }
});

test("Only Sync may carry the text binding of one Vaultwarden server", async () => {
  const pin = {
    type: "plain_text",
    name: "VAULTWARDEN_ORIGIN",
    text: "https://vaultwarden.example.test",
  };
  const check = (worker, ...bindings) =>
    checkDeployment(
      account,
      "synthetic",
      host,
      fixture(({ result }, path) => {
        if (path === "/versions/latest") result.bindings.push(...bindings);
      }, worker).request,
    );
  await check("sync", pin);
  for (const [worker, ...bindings] of [
    ["vault", pin],
    ["mcp", pin],
    ["sync", pin, pin],
    ["sync", { ...pin, name: "OTHER_ORIGIN" }],
    ["sync", { ...pin, type: "service" }],
  ])
    await assert.rejects(
      check(worker, ...bindings),
      new RegExp("configuration for " + worker, "u"),
    );
});

test("The active deployment and version must match the action outputs at each stage", async () => {
  const release = { version: id, deployment: deployment.id };
  const { request, paths } = fixture();
  await checkDeployment(account, "synthetic", host, request, { vault: release }, "vault");
  assert.ok(paths.every(([worker]) => worker === "vault"));
  paths.length = 0;
  await checkDeployment(
    account,
    "synthetic",
    host,
    request,
    { vault: release, sync: release },
    "sync",
  );
  assert.deepEqual([...new Set(paths.map(([worker]) => worker))], ["vault", "sync"]);
  await checkDeployment(account, "synthetic", host, request, {
    vault: release,
    sync: release,
    mcp: release,
  });
  for (const wrong of [
    undefined,
    {},
    { ...release, version: "" },
    { ...release, deployment: id },
  ]) {
    await assert.rejects(
      checkDeployment(account, "synthetic", host, request, { vault: release, sync: wrong }),
      /release for sync/u,
    );
    await assert.rejects(
      checkDeployment(account, "synthetic", host, request, { vault: wrong }, "vault"),
      /release for vault/u,
    );
    await assert.rejects(
      checkDeployment(account, "synthetic", host, request, {
        vault: release,
        sync: release,
        mcp: wrong,
      }),
      /release for mcp/u,
    );
  }
});

test("Only the management binding reaches the read service and only owner bindings reach enrollment", async () => {
  const owner = { consumer: "recludat-owner", scope: "enroll-v1" };
  const management = { consumer: "recludat-mcp", scope: "read-v1" };
  const { request } = fixture(({ result }, path) => {
    if (path === "/versions/latest") {
      result.bindings[0].props = owner;
      result.bindings[1].props = owner;
      result.bindings[2].props = management;
    }
  }, "mcp");
  await checkDeployment(account, "synthetic", host, request);
  for (const alter of [
    (b) => b.shift(),
    (b) => b.push({ type: "service", name: "EXTRA" }),
    (b) => {
      b[0].service = "recludat-vault";
    },
    (b) => {
      b[0].props = management;
    },
    (b) => {
      b[1].name = "OWNER_SYNC";
    },
    (b) => {
      b[1].entrypoint = "Management";
    },
    (b) => {
      b[1].environment = "test";
    },
    (b) => {
      b[2].entrypoint = "Enrollment";
    },
    (b) => {
      b[2].props = { ...management, extra: 1 };
    },
    (b) => {
      b[2].props = owner;
    },
    (b) => {
      b[3].type = "plain_text";
    },
    (b) => {
      b[4].type = "plain_text";
    },
    (b) => {
      b.at(-1).entrypoint = "Management";
    },
    (b) => {
      b.at(-1).props = management;
    },
    (b) => {
      b.at(-1).name = "WRITES";
    },
  ]) {
    const changed = fixture(({ result }, path) => {
      if (path === "/versions/latest") alter(result.bindings);
    }, "mcp");
    await assert.rejects(
      checkDeployment(account, "synthetic", host, changed.request),
      /configuration for mcp/u,
    );
  }
});

test("Only the version that a release replaces can lack the write binding", async () => {
  const release = { version: id, deployment: deployment.id };
  const { request } = fixture(({ result }) => {
    for (const { bindings } of [result, result.resources ?? {}])
      if (bindings?.at(-1).name === "CHANGES") bindings.pop();
  }, "mcp");
  await checkDeployment(account, "synthetic", host, request);
  await assert.rejects(
    checkDeployment(account, "synthetic", host, request, {
      vault: release,
      sync: release,
      mcp: release,
    }),
    /configuration for mcp/u,
  );
});

test("Only the check before a release accepts an MCP Worker that was never deployed", async () => {
  const release = { version: id, deployment: deployment.id };
  const undeployed = (worker) =>
    fixture(({ result }, path) => {
      if (path === "/deployments?per_page=1") result.deployments = [];
    }, worker).request;
  await checkDeployment(account, "synthetic", host, undeployed("mcp"));
  await assert.rejects(
    checkDeployment(account, "synthetic", host, undeployed("sync")),
    /for sync/u,
  );
  await assert.rejects(
    checkDeployment(account, "synthetic", host, undeployed("mcp"), {
      vault: release,
      sync: release,
      mcp: release,
    }),
    /for mcp/u,
  );
  const exposed = fixture(({ result }, path) => {
    if (path === "/deployments?per_page=1") result.deployments = [];
    if (path === "/subdomain") result.enabled = true;
  }, "mcp").request;
  await assert.rejects(
    checkDeployment(account, "synthetic", host, exposed),
    /URL settings for mcp/u,
  );
});

test("The first release installs the settings only into an MCP Worker that was never deployed", async () => {
  const values = Object.fromEntries(mcp.map((name) => [name, "synthetic $" + name]));
  const env = { CLOUDFLARE_ACCOUNT_ID: account, CLOUDFLARE_API_TOKEN: "synthetic", ...values };
  const api = (deployments) => async (url, options) => {
    assert.ok(url.endsWith("/workers/scripts/recludat-mcp/deployments?per_page=1"));
    assert.equal(options.method, "GET");
    assert.equal(options.redirect, "error");
    assert.equal(options.headers.Authorization, "Bearer synthetic");
    return Response.json({ success: true, result: { deployments } });
  };
  let file;
  const deploy = (path) => {
    file = path;
    const descriptor = openSync(path, "r");
    try {
      assert.equal(fstatSync(descriptor).mode & 0o777, 0o600);
      assert.deepEqual(JSON.parse(readFileSync(descriptor, "utf8")), values);
    } finally {
      closeSync(descriptor);
    }
  };
  assert.equal(await firstRelease(env, api([]), deploy), true);
  assert.equal(existsSync(file), false);
  await assert.rejects(
    firstRelease(env, api([]), (path) => {
      file = path;
      throw new Error("failed");
    }),
    /failed/u,
  );
  assert.equal(existsSync(file), false);

  const never = () => assert.fail("must not deploy");
  assert.equal(await firstRelease(env, api([deployment]), never), false);
  await assert.rejects(firstRelease(env, api(undefined), never), /Unavailable/u);
  for (const value of [undefined, "", " ", "value\n"])
    await assert.rejects(firstRelease({ ...env, OWNER_SUBJECT: value }, api([]), never), {
      message: "Set these production environment secrets first: OWNER_SUBJECT",
    });
  await assert.rejects(
    firstRelease(env, async () => new Response("private details", { status: 403 }), never),
    { message: "Unavailable deployment metadata for mcp" },
  );
  await assert.rejects(
    firstRelease({ ...env, CLOUDFLARE_API_TOKEN: "" }, never, never),
    /configuration/u,
  );
});

test("The first release deploys the prebuilt MCP Worker and stops when cf fails", async (t) => {
  const directory = mkdtempSync(join(tmpdir(), "recludat-cf-"));
  const path = process.env.PATH;
  t.after(() => {
    process.env.PATH = path;
    rmSync(directory, { recursive: true });
  });
  process.env.PATH = directory + ":" + path;
  const log = join(directory, "log");
  const stub = (status) =>
    writeFileSync(
      join(directory, "cf"),
      `#!/bin/sh\n{ pwd; printf '%s\\n' "$@"; } > '${log}'\nexit ${status}\n`,
      { mode: 0o755 },
    );
  const env = {
    CLOUDFLARE_ACCOUNT_ID: account,
    CLOUDFLARE_API_TOKEN: "synthetic",
    ...Object.fromEntries(mcp.map((name) => [name, "synthetic"])),
  };
  const request = async () => Response.json({ success: true, result: { deployments: [] } });
  stub(0);
  assert.equal(await firstRelease(env, request), true);
  const [cwd, ...args] = readFileSync(log, "utf8").trim().split("\n");
  assert.ok(cwd.endsWith("/workers/mcp"));
  assert.equal(
    args.slice(0, -1).join(" "),
    "deploy --prebuilt --mode production --worker recludat-mcp --no-provision --secrets-file",
  );
  stub(1);
  await assert.rejects(firstRelease(env, request), /first MCP release failed/u);
});

test("Only MCP has a host, and it is the protected one after a release", async () => {
  const release = { version: id, deployment: deployment.id };
  const all = { vault: release, sync: release, mcp: release };
  const attached = (worker, ...names) =>
    fixture(({ result }, path) => {
      if (path === "") result.references.domains = names.map((name) => ({ hostname: name }));
    }, worker).request;
  await checkDeployment(account, "synthetic", host, attached("mcp"));
  for (const [worker, names, released] of [
    ["vault", [host], undefined],
    ["sync", [host], undefined],
    ["mcp", ["other.example.test"], undefined],
    ["mcp", [host, "other.example.test"], all],
    ["mcp", [], all],
  ])
    await assert.rejects(
      checkDeployment(account, "synthetic", host, attached(worker, ...names), released),
      { message: "Unexpected custom domains for " + worker },
    );
  const unreadable = fixture(({ result }, path) => {
    if (path === "") delete result.references;
  }).request;
  await assert.rejects(
    checkDeployment(account, "synthetic", host, unreadable),
    /domains for sync/u,
  );
  for (const wrong of [
    undefined,
    "",
    " " + host,
    "https://" + host,
    "*.example.test",
    host + "," + host,
  ])
    await assert.rejects(
      checkDeployment(account, "synthetic", wrong, assert.fail),
      /configuration/u,
    );
});

test("MCP requires all five inherited settings with the expected types", async () => {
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
    }, "mcp");
    await assert.rejects(checkDeployment(account, "synthetic", host, request), /bindings for mcp/u);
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
    await assert.rejects(
      checkDeployment(account, "synthetic", host, request),
      /bindings for sync/u,
    );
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
    // The test above covers an MCP Worker without a deployment.
    const undeployed = response.deployments?.length === 0;
    for (const worker of undeployed ? ["sync"] : ["sync", "mcp"]) {
      const { request } = fixture((body, path) => {
        if (path === target) body.result = response;
      }, worker);
      await assert.rejects(
        checkDeployment(account, "synthetic", host, request),
        new RegExp("for " + worker, "u"),
      );
    }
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
    await assert.rejects(checkDeployment(account, "synthetic", host, request), {
      message: "Unavailable deployment metadata for vault",
    });
  }
  const { request, paths } = fixture();
  await assert.rejects(checkDeployment("wrong", "synthetic", host, request), /configuration/u);
  await assert.rejects(checkDeployment(account, "", host, request), /configuration/u);
  await assert.rejects(
    checkDeployment(account, "synthetic", host, request, undefined, "other"),
    /configuration/u,
  );
  assert.equal(paths.length, 0);
});
