import assert from "node:assert/strict";
import test from "node:test";
import { initialize } from "../scripts/private-keys.mjs";

const env = {
  GITHUB_REPOSITORY: "risu729/recludat",
  GITHUB_REF: "refs/heads/main",
  GITHUB_REF_PROTECTED: "true",
  GITHUB_EVENT_NAME: "push",
  GITHUB_RUN_ATTEMPT: "1",
  GITHUB_SHA: "a".repeat(40),
  GH_TOKEN: "repository",
  CLOUDFLARE_ACCOUNT_ID: "1".repeat(32),
  CLOUDFLARE_API_TOKEN: "worker",
};
const binding = { type: "secret_text", name: "PROTECTION_KEY" };
const hosts = ["recludat-vault", "recludat-sync"];
const uuid = (n) => "aaaaaaaa-bbbb-cccc-dddd-" + String(n).padStart(12, "0");

function fixture(interrupt = () => {}) {
  const calls = [];
  const writes = [];
  const committed = [true, false];
  let generated = 1;
  const reports = [];
  const request = async (url, options) => {
    const { method, body, headers } = options;
    assert.equal(options.redirect, "error");
    assert.ok(options.signal instanceof AbortSignal);
    if (url === "https://api.github.com/repos/risu729/recludat/git/ref/heads/main") {
      assert.equal(method, "GET");
      assert.equal(headers.Authorization, "Bearer repository");
      assert.equal(body, undefined);
      return Response.json({ object: { sha: env.GITHUB_SHA } });
    }
    assert.equal(headers.Authorization, "Bearer worker");
    const root =
      "https://api.cloudflare.com/client/v4/accounts/" + env.CLOUDFLARE_ACCOUNT_ID + "/workers";
    assert.ok(url.startsWith(root));
    const path = url.slice(root.length);
    const i = path.includes(hosts[0]) || path.includes("a".repeat(32)) ? 0 : 1;
    const name = hosts[i];
    const id = (i ? "b" : "a").repeat(32);
    const number = committed[i] ? 15 : 14;
    const version = uuid(10 * i + number);
    const secrets = committed[i] ? [binding] : [];
    const endpoints = {
      ["/workers/" + name]: {
        id,
        name,
        logpush: false,
        tail_consumers: [],
        subdomain: { enabled: false, previews_enabled: false },
      },
      ["/workers/" + id + "/versions/latest"]: {
        id: version,
        number,
        bindings: [
          {
            type: "service",
            name: i ? "INGEST" : "PROVIDER",
            service: hosts[1 - i],
            entrypoint: i ? "SyncIngress" : "Refresh",
            environment: "production",
          },
          ...secrets,
        ],
        exports: {
          [i ? "SyncState" : "VaultState"]: { type: "durable-object", storage: "sqlite" },
        },
      },
      ["/scripts/" + name + "/deployments?per_page=1"]: {
        deployments: [
          {
            id: uuid(100 + 10 * i + number),
            strategy: "percentage",
            versions: [{ version_id: version, percentage: 100 }],
          },
        ],
      },
      ["/scripts/" + name + "/secrets"]: secrets,
    };
    calls.push({ method, name, path });
    assert.ok(Object.hasOwn(endpoints, path));
    let result = endpoints[path];
    if (method === "PUT") {
      assert.equal(path, "/scripts/" + name + "/secrets");
      assert.equal(headers["Content-Type"], "application/json");
      assert.equal(committed[i], false);
      const { text, ...metadata } = JSON.parse(body);
      assert.deepEqual(metadata, binding);
      assert.equal(text, Buffer.alloc(32, i + 1).toString("base64url"));
      writes.push(name);
      committed[i] = true;
      result = binding;
    } else {
      assert.equal(method, "GET");
      assert.equal(body, undefined);
    }
    const response = { success: true, result, errors: [] };
    const injected = interrupt({ path, name, method, writes, response, calls });
    return injected ?? Response.json(response);
  };
  return {
    writes,
    calls,
    reports,
    start: (overrides = {}, rng) =>
      initialize(
        { ...env, ...overrides },
        request,
        async () => {},
        rng ?? ((n) => Buffer.alloc(n, ++generated)),
        (s) => reports.push(s),
      ),
  };
}

test("Recover only empty Sync once, leave Vault unchanged, and never touch a populated Sync", async () => {
  const { start, calls, writes, reports } = fixture();
  await start();
  assert.deepEqual(writes, [hosts[1]]);
  const first = calls.findIndex((c) => c.method === "PUT");
  for (const host of hosts) {
    assert.equal(calls.slice(0, first).filter((c) => c.name === host).length, 8);
    assert.ok(
      calls.slice(first + 1).some((c) => c.name === host && c.path.includes("deployments")),
    );
  }
  assert.equal(reports.at(-1), "Verified unchanged Vault and active Sync.");
  await assert.rejects(start());
  assert.deepEqual(
    calls.filter((c) => c.method === "PUT").map((c) => c.path),
    ["/scripts/recludat-sync/secrets"],
  );
});

test("Initial setup never runs for a different ref, event, repository, debug run or retry", async () => {
  for (const change of [
    { GITHUB_REPOSITORY: "another/recludat" },
    { GITHUB_REF: "refs/heads/other" },
    { GITHUB_REF_PROTECTED: "false" },
    { GITHUB_EVENT_NAME: "workflow_dispatch" },
    { GITHUB_RUN_ATTEMPT: "2" },
    { RUNNER_DEBUG: "1" },
    { CLOUDFLARE_ACCOUNT_ID: "untrusted/endpoint" },
    { CLOUDFLARE_API_TOKEN: "" },
    { GH_TOKEN: "" },
  ]) {
    const { start, calls } = fixture();
    await assert.rejects(start(change));
    assert.equal(calls.length, 0);
  }
  const { start, writes } = fixture();
  await assert.rejects(start({ GITHUB_SHA: "b".repeat(40) }));
  await assert.rejects(start({}, () => Buffer.alloc(31)));
  assert.deepEqual(writes, []);
});

test("Require private, active SQLite Workers and empty Sync", async () => {
  for (const mutate of [
    (r) => {
      if (r.subdomain) r.tail_consumers.push({ service: "other" });
    },
    (r) => {
      if (r.subdomain) r.logpush = true;
    },
    (r) => {
      if (r.bindings) r.bindings[0].service = "other";
    },
    (r) => {
      if (r.bindings) r.bindings[0].entrypoint = "other";
    },
    (r) => {
      if (r.bindings) r.exports.SyncState.state = "expecting-transfer";
    },
    (r) => {
      if (r.subdomain) r.subdomain.previews_enabled = true;
    },
    (r) => {
      if (r.subdomain) r.subdomain.enabled = true;
    },
    (r) => {
      if (r.subdomain) r.id = "wrong";
    },
    (r) => {
      if (r.bindings) r.exports.SyncState.storage = "kv";
    },
    (r) => {
      if (r.bindings) r.bindings.push({ ...binding, type: "plain_text" });
    },
    (r) => {
      if (Array.isArray(r)) r.push(binding);
    },
    (r) => {
      if (r.deployments) r.deployments[0].versions[0].percentage = 99;
    },
    (r) => {
      if (r.deployments) r.deployments[0].versions[0].version_id = uuid(42);
    },
  ]) {
    const { start, writes } = fixture(({ name, response }) => {
      if (name === hosts[1]) mutate(response.result);
    });
    await assert.rejects(start());
    assert.deepEqual(writes, []);
  }
});

test("A changed baseline, ambiguous request or unexpected version stops further writes", async () => {
  for (const change of [
    ({ response, writes }) => {
      if (writes.length && response.result.bindings)
        response.result.bindings[0].entrypoint = "other";
    },
    ({ response, writes }) => {
      if (writes.length && response.result.bindings)
        response.result.bindings[0].props = { scope: "other" };
    },
    ({ response, writes }) => {
      if (writes.length && response.result.exports?.VaultState)
        response.result.exports.VaultState.state = "expecting-transfer";
    },
    ({ method }) => {
      if (method === "PUT") throw new Error("interrupted");
    },
    ({ method }) => (method === "PUT" ? new Response(null, { status: 307 }) : undefined),
    ({ method }) => (method === "PUT" ? new Response(null, { status: 503 }) : undefined),
    ({ method, response }) => {
      if (method === "PUT") response.errors.push({ code: 1 });
    },
    ({ method, response }) => {
      if (method === "PUT") response.result = { name: "unexpected" };
    },
    ({ response, writes }) => {
      if (writes.length && response.result.number) response.result.number = 14;
    },
    ({ response, writes }) => {
      if (writes.length && response.result.subdomain) response.result.subdomain.enabled = true;
    },
    ({ name, response, writes }) => {
      if (writes.length && name === hosts[0] && response.result.deployments)
        response.result.deployments[0].id = uuid(90);
    },
  ]) {
    const { start, writes } = fixture(change);
    await assert.rejects(start());
    assert.deepEqual(writes, [hosts[1]]);
  }
});

test("Readback can poll after an acknowledged write and a failed request cannot repeat", async () => {
  let stale = true;
  const delayed = fixture(({ method, writes }) => {
    if (method === "GET" && writes.length && stale) {
      stale = false;
      return new Response(null, { status: 503 });
    }
  });
  await delayed.start();
  assert.equal(stale, false);
  assert.deepEqual(delayed.writes, [hosts[1]]);
  const partial = fixture(({ method, name }) => {
    if (method === "PUT" && name === hosts[1]) throw new Error("interrupted");
  });
  await assert.rejects(partial.start());
  await assert.rejects(partial.start());
  assert.deepEqual(partial.writes, [hosts[1]]);
  assert.equal(partial.reports.at(-1), "Verified unchanged Vault and active Sync.");
});

test("Confirm metadata independent of optional PUT fields and gaps in version numbers", async () => {
  const f = fixture(({ method, name, response, writes }) => {
    if (method === "PUT") response.result = {};
    if (writes.length && name === hosts[1] && response.result.number) response.result.number = 17;
  });
  await f.start();
  assert.deepEqual(f.writes, [hosts[1]]);
});

test("Refuse any write on a stale, incomplete or changed baseline", async () => {
  for (const change of [
    ({ name, response }) => {
      if (name === hosts[0] && Array.isArray(response.result)) response.result.length = 0;
    },
    ({ name, response }) => {
      if (name === hosts[0] && response.result.number) response.result.number++;
    },
    ({ name, response }) => {
      if (name === hosts[1] && response.result.number) response.result.number++;
    },
    ({ name, response, calls }) => {
      if (name === hosts[1] && Array.isArray(response.result) && calls.length > 8)
        response.result.push(binding);
    },
    ({ name, response, calls }) => {
      if (name === hosts[0] && response.result.deployments && calls.length > 8)
        response.result.deployments[0].id = uuid(43);
    },
  ]) {
    const f = fixture(change);
    await assert.rejects(f.start());
    assert.equal(f.calls.filter((c) => c.method === "PUT").length, 0);
  }
});

test("Always inspect Vault after an ambiguous PUT even if Sync stays unavailable", async () => {
  const f = fixture(({ method, name, writes }) => {
    if (writes.length && name === hosts[1]) {
      if (method === "PUT") throw new Error("interrupted");
      return new Response(null, { status: 503 });
    }
  });
  await assert.rejects(f.start());
  assert.equal(f.calls.filter((c) => c.method === "PUT").length, 1);
  const last = f.calls.at(-1);
  assert.equal(last.name, hosts[0]);
  assert.equal(last.method, "GET");
  assert.ok(last.path.includes("deployments"));
});

test("Vault identity and active version must stay the same after the write", async () => {
  for (const field of ["worker", "version", "number"]) {
    const f = fixture(({ name, response, writes }) => {
      const r = response.result;
      if (!writes.length || name !== hosts[0]) return;
      if (field === "worker" && r.subdomain) r.id = "c".repeat(32);
      if (field === "version" && r.number) r.id = uuid(77);
      if (field === "version" && r.deployments) r.deployments[0].versions[0].version_id = uuid(77);
      if (field === "number" && r.number) r.number++;
    });
    await assert.rejects(f.start());
    assert.deepEqual(f.writes, [hosts[1]]);
  }
});
