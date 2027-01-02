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
import { applyLogs, checkDeployment, removeSchedules, workerId } from "../scripts/deployment.mjs";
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
const ids = {
  MCP_WORKER_ID: "b".repeat(32),
  VAULT_WORKER_ID: "c".repeat(32),
  LUSTRET_WORKER_ID: "f".repeat(32),
  RECLUDAT_WORKER_ID: "9".repeat(32),
  KOGANE_WORKER_IDS: "d".repeat(32) + "," + "e".repeat(32),
};
const plain = (name, value = ids[name]) => ({ type: "plain_text", name, text: value });
const oidc = (name, audience) => ({ type: "oidc_token", name, audience });
const callers = {
  vault: () => [
    plain("ACCOUNT_ID", account),
    plain("MCP_WORKER_ID"),
    plain("LUSTRET_WORKER_ID"),
    plain("RECLUDAT_WORKER_ID"),
    plain("KOGANE_WORKER_IDS"),
    oidc("SOURCE_TOKEN", "recludat-sync/source-v1"),
  ],
  sync: () => [plain("ACCOUNT_ID", account), plain("MCP_WORKER_ID"), plain("VAULT_WORKER_ID")],
  mcp: () => [
    oidc("READ_TOKEN", "recludat-vault/read-v1"),
    oidc("WRITE_TOKEN", "recludat-vault/write-v1"),
    oidc("ENROLL_VAULT_TOKEN", "recludat-vault/enroll-v1"),
    oidc("ENROLL_SYNC_TOKEN", "recludat-sync/enroll-v1"),
  ],
};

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
    ...callers.mcp(),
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
                ...(worker === "vault"
                  ? [
                      {
                        type: "service",
                        name: "PROVIDER",
                        service: "recludat-sync",
                        entrypoint: "Refresh",
                        environment: "production",
                      },
                    ]
                  : []),
                ...callers[worker](),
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
      v.exports.VaultState.state = "expecting-transfer";
    },
    (v) => {
      v.exports.VaultState.storage = "kv";
    },
  ]) {
    const { request } = fixture((body, path) => {
      if (path === "/versions/latest") alter(body.result);
    }, "vault");
    await assert.rejects(
      checkDeployment(account, "synthetic", host, request),
      /configuration for vault/u,
    );
  }
});

test("A released version has nothing of the comparison harness", async () => {
  const release = { version: id, deployment: deployment.id };
  const all = { ids, vault: release, sync: release, mcp: release };
  const ingest = { type: "service", name: "INGEST", service: "recludat-vault" };
  for (const [worker, alter, before] of [
    ["sync", (v) => v.bindings.push({ ...ingest, entrypoint: "SyncIngress" }), true],
    ["sync", (v) => v.bindings.push({ ...ingest, name: "SOURCE" }), false],
    ["vault", (v) => v.bindings.push({ ...ingest, name: "CONTROL" }), false],
    ["vault", (v) => Object.assign(v.exports, { SyncIngress: { type: "worker" } }), true],
    ["vault", (v) => Object.assign(v.exports, { Pateat: { type: "worker" } }), true],
  ]) {
    const { request } = fixture((body, path) => {
      if (path === "/versions/latest") alter(body.result);
    }, worker);
    const refused = { message: "Unverified Worker configuration for " + worker };
    await assert.rejects(checkDeployment(account, "synthetic", host, request, all), refused);
    // The version that the release replaces may still have it.
    const replaced = checkDeployment(account, "synthetic", host, request);
    if (before) await replaced;
    else await assert.rejects(replaced, refused);
  }
});

test("The active deployment and version must match the action outputs at each stage", async () => {
  const release = { version: id, deployment: deployment.id };
  const { request, paths } = fixture();
  await checkDeployment(account, "synthetic", host, request, { ids, vault: release }, "vault");
  assert.ok(paths.every(([worker]) => worker === "vault"));
  paths.length = 0;
  await checkDeployment(
    account,
    "synthetic",
    host,
    request,
    { ids, vault: release, sync: release },
    "sync",
  );
  assert.deepEqual([...new Set(paths.map(([worker]) => worker))], ["vault", "sync"]);
  await checkDeployment(account, "synthetic", host, request, {
    ids,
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
      checkDeployment(account, "synthetic", host, request, { ids, vault: release, sync: wrong }),
      /release for sync/u,
    );
    await assert.rejects(
      checkDeployment(account, "synthetic", host, request, { ids, vault: wrong }, "vault"),
      /release for vault/u,
    );
    await assert.rejects(
      checkDeployment(account, "synthetic", host, request, {
        ids,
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

test("Only the version that a release replaces can lack the bindings that identify callers", async () => {
  const release = { version: id, deployment: deployment.id };
  const all = { ids, vault: release, sync: release, mcp: release };
  const remove = (bindings, index) => bindings.splice(index, 1);
  for (const worker of ["vault", "sync", "mcp"]) {
    const names = callers[worker]().map(({ name }) => name);
    const altered = (alter) =>
      fixture(({ result }, path) => {
        if (path === "/versions/latest") alter(result);
      }, worker).request;
    const refused = { message: "Unverified Worker configuration for " + worker };
    const old = altered((version) => {
      version.bindings = version.bindings.filter(({ name }) => !names.includes(name));
    });
    await checkDeployment(account, "synthetic", host, old);
    await assert.rejects(checkDeployment(account, "synthetic", host, old, all), refused);
    for (const name of names)
      for (const alter of [
        remove,
        (bindings, index) => {
          bindings[index].type = "json";
        },
        (bindings, index) => {
          bindings[index].name = "OTHER";
        },
        (bindings, index) => {
          if (bindings[index].audience) bindings[index].audience += "0";
          else bindings[index].text = "d".repeat(31);
        },
      ]) {
        const request = altered(({ bindings }) =>
          alter(
            bindings,
            bindings.findIndex((b) => b.name === name),
          ),
        );
        await assert.rejects(checkDeployment(account, "synthetic", host, request, all), refused);
        // The ID of the Worker that replaces these came later than the other bindings.
        const before = checkDeployment(account, "synthetic", host, request);
        if (name === "RECLUDAT_WORKER_ID" && alter === remove) await before;
        else await assert.rejects(before, refused);
      }
  }
  // The API may leave out what a token binding was declared with.
  const omitted = fixture(({ result }, path) => {
    if (path === "/versions/latest") for (const b of result.bindings) delete b.audience;
  }, "mcp").request;
  await checkDeployment(account, "synthetic", host, omitted, all);
  const weaker = fixture(({ result }, path) => {
    if (path === "/versions/latest")
      result.bindings.find(({ name }) => name === "READ_TOKEN").alg = "RS256";
  }, "mcp").request;
  await assert.rejects(checkDeployment(account, "synthetic", host, weaker, all), /for mcp/u);
  // Another valid ID passes before a release, which replaces it, but not after.
  const { request } = fixture(({ result }, path) => {
    if (path === "/versions/latest")
      result.bindings.find(({ name }) => name === "VAULT_WORKER_ID").text = "d".repeat(32);
  });
  await checkDeployment(account, "synthetic", host, request);
  await assert.rejects(checkDeployment(account, "synthetic", host, request, all), /for sync/u);
  const unnamed = { ...ids, KOGANE_WORKER_IDS: "" };
  const without = ["VAULT_WORKER_ID", "LUSTRET_WORKER_ID", "RECLUDAT_WORKER_ID"].map((name) => ({
    ...ids,
    [name]: "",
  }));
  for (const wrong of [undefined, {}, ...without, unnamed])
    await assert.rejects(
      checkDeployment(account, "synthetic", host, assert.fail, { ...all, ids: wrong }),
      { message: "Missing or invalid Worker IDs" },
    );
});

test("The build gets the ID of a calling Worker from Cloudflare", async () => {
  const answer = (result) => async (url, options) => {
    assert.ok(url.endsWith("/accounts/" + account + "/workers/workers/recludat-mcp"));
    assert.equal(options.method, "GET");
    assert.equal(options.redirect, "error");
    assert.equal(options.headers.Authorization, "Bearer synthetic");
    return Response.json({ success: true, errors: [], result });
  };
  const read = (request) => workerId(account, "synthetic", "mcp", request);
  assert.equal(await read(answer({ id: ids.MCP_WORKER_ID })), ids.MCP_WORKER_ID);
  for (const result of [{}, { id: 1 }, { id: "b".repeat(31) }, { id: ids.MCP_WORKER_ID + "\n" }])
    await assert.rejects(read(answer(result)), { message: "Unavailable ID for mcp" });
  await assert.rejects(
    read(async () => new Response("private details", { status: 403 })),
    { message: "Unavailable deployment metadata for mcp" },
  );
  // The Worker that replaces the three has no suffix in its name.
  const plainName = (reply) =>
    workerId(account, "synthetic", "", async (url, options) => {
      assert.ok(url.endsWith("/accounts/" + account + "/workers/workers/recludat"));
      return await reply(url, options);
    });
  const whole = async () =>
    Response.json({ success: true, errors: [], result: { id: ids.RECLUDAT_WORKER_ID } });
  assert.equal(await plainName(whole), ids.RECLUDAT_WORKER_ID);
  await assert.rejects(
    plainName(async () => new Response(null, { status: 403 })),
    { message: "Unavailable deployment metadata for recludat" },
  );
  await assert.rejects(workerId(undefined, "synthetic", "mcp", assert.fail), /configuration/u);
  await assert.rejects(workerId(account, "", "mcp", assert.fail), /configuration/u);
  await assert.rejects(workerId(account, "synthetic", "other", assert.fail), /configuration/u);
});

test("A release removes the schedules of the MCP Worker", async () => {
  const run = async (...answers) => {
    const sent = [];
    const removed = await removeSchedules(account, "synthetic", async (url, options) => {
      assert.ok(url.endsWith("/accounts/" + account + "/workers/scripts/recludat-mcp/schedules"));
      assert.equal(options.redirect, "error");
      assert.equal(options.headers.Authorization, "Bearer synthetic");
      sent.push([options.method, options.body]);
      return answers.shift();
    });
    return { removed, sent };
  };
  const answer = (...schedules) =>
    Response.json({ success: true, errors: [], result: { schedules } });
  const cron = { cron: "*/15 * * * *" };
  assert.deepEqual(await run(answer()), { removed: false, sent: [["GET", undefined]] });
  assert.deepEqual(await run(answer(cron), answer()), {
    removed: true,
    sent: [
      ["GET", undefined],
      ["PUT", "[]"],
    ],
  });
  await assert.rejects(run(answer(cron), answer(cron)), { message: "Unremoved schedules for mcp" });
  await assert.rejects(run(answer(cron), new Response("private details", { status: 403 })), {
    message: "Unavailable deployment metadata for mcp",
  });
  await assert.rejects(run(Response.json({ success: true, errors: [], result: {} })), {
    message: "Unavailable schedules for mcp",
  });
  await assert.rejects(removeSchedules("wrong", "synthetic", assert.fail), /configuration/u);
  await assert.rejects(removeSchedules(account, "", assert.fail), /configuration/u);
});

test("A release applies the log settings of the build and reads them back", async () => {
  const run = async (config, ...answers) => {
    const sent = [];
    await applyLogs(account, "synthetic", "mcp", config, async (url, options) => {
      const path = "/accounts/" + account + "/workers/scripts/recludat-mcp/script-settings";
      assert.ok(url.endsWith(path));
      assert.equal(options.redirect, "error");
      sent.push([options.method, options.body && JSON.parse(options.body)]);
      return answers.shift();
    });
    return sent;
  };
  const answer = (observability) =>
    Response.json({ success: true, errors: [], result: { logpush: false, observability } });
  const config = { enabled: true, redactQueryString: true, traces: { enabled: false } };
  const logs = { enabled: true, head_sampling_rate: 1, invocation_logs: true, persist: true };
  const applied = {
    enabled: true,
    head_sampling_rate: 1,
    redact_query_string: true,
    logs,
    traces: { enabled: false },
  };
  assert.deepEqual(await run(config, answer(applied), answer(applied)), [
    ["PATCH", { observability: applied }],
    ["GET", undefined],
  ]);
  // Vault and Sync do not name the query, and the API adds its own values.
  const plain = { ...applied, redact_query_string: false };
  const more = {
    ...plain,
    logs: { ...logs, destinations: [] },
    traces: { enabled: false, persist: true },
  };
  const [[, body]] = await run(
    { enabled: true, traces: { enabled: false } },
    answer(),
    answer(more),
  );
  assert.deepEqual(body, { observability: plain });
  for (const found of [
    null,
    { ...applied, head_sampling_rate: 0 },
    { ...applied, logs: { ...logs, persist: false } },
    { ...applied, logs: { ...logs, invocation_logs: false } },
    { ...applied, logs: { ...logs, destinations: ["elsewhere"] } },
    { ...applied, enabled: false },
    { ...applied, logs: { enabled: false } },
    { ...applied, traces: { enabled: true } },
    { ...applied, redact_query_string: false },
  ])
    await assert.rejects(run(config, answer(applied), answer(found)), {
      message: "Unapplied log settings for mcp",
    });
  await assert.rejects(run(config, new Response("private details", { status: 403 })), {
    message: "Unavailable deployment metadata for mcp",
  });
  for (const wrong of [
    undefined,
    { ...config, enabled: false },
    { enabled: true },
    { ...config, headSamplingRate: 0.5 },
  ])
    await assert.rejects(run(wrong), { message: "Unexpected log settings for mcp" });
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
      ids,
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

test("Only MCP can have a custom domain, and only the protected host", async () => {
  const release = { version: id, deployment: deployment.id };
  const all = { ids, vault: release, sync: release, mcp: release };
  const attached = (worker, ...names) =>
    fixture(({ result }, path) => {
      if (path === "") result.references.domains = names.map((name) => ({ hostname: name }));
    }, worker).request;
  for (const names of [[], [host]])
    for (const released of [undefined, all])
      await checkDeployment(account, "synthetic", host, attached("mcp", ...names), released);
  for (const [worker, names, released] of [
    ["vault", [host], undefined],
    ["sync", [host], undefined],
    ["vault", [host], all],
    ["sync", [host], all],
    ["mcp", ["other.example.test"], undefined],
    ["mcp", [host, "other.example.test"], all],
    ["mcp", ["other.example.test"], all],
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

test("MCP requires all five settings with the expected types", async () => {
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
