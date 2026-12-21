import assert from "node:assert/strict";
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import {
  checkProvenance,
  checkRecovery,
  checkRun,
  inspectPair,
  needsRegistration,
  packPair,
  releaseAction,
  waitForPublication,
} from "../scripts/release.mjs";

const main = "refs/heads/main";
const head = "a".repeat(40);
const path = ".github/workflows/release.yml";
const repository = "https://github.com/risu729/recludat";
const version = "1.2.3";
const pair = ["client", "provider"].map((part) => ({
  name: "@risu729/recludat-" + part,
  version,
  integrity: "sha512-" + Buffer.alloc(64, part.length).toString("base64"),
}));

test("release requires protected main, the dedicated hosted workflow and only GitHub OIDC", () => {
  const env = {
    GITHUB_ACTIONS: "true",
    GITHUB_EVENT_NAME: "push",
    GITHUB_REF: main,
    GITHUB_REF_PROTECTED: "true",
    GITHUB_REPOSITORY: "risu729/recludat",
    GITHUB_SERVER_URL: "https://github.com",
    GITHUB_REPOSITORY_ID: "1",
    GITHUB_REPOSITORY_OWNER_ID: "2",
    GITHUB_RUN_ID: "3",
    GITHUB_RUN_ATTEMPT: "1",
    GITHUB_WORKFLOW_REF: `risu729/recludat/${path}@${main}`,
    GITHUB_WORKFLOW_SHA: head,
    GITHUB_SHA: head,
    RUNNER_ENVIRONMENT: "github-hosted",
    ACTIONS_ID_TOKEN_REQUEST_URL: "https://example.invalid/",
    ACTIONS_ID_TOKEN_REQUEST_TOKEN: "fixture",
  };
  checkRun(env, head);
  for (const key of Object.keys(env)) assert.throws(() => checkRun({ ...env, [key]: "" }, head));
  for (const key of ["NPM_TOKEN", "NODE_AUTH_TOKEN", "NPM_ID_TOKEN"]) {
    assert.throws(() => checkRun({ ...env, [key]: "fixture" }, head));
  }
  assert.throws(() => checkRun(env, "b".repeat(40)));
});

test("both tarballs use the release version and the sources stay unchanged", (t) => {
  const root = mkdtempSync(join(tmpdir(), "recludat-pack-test-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const archive = repository + "/archive/refs/tags/v";
  const placeholder = archive + "0.0.0-development.tar.gz";
  for (const pkg of pair) {
    const source = join(root, "packages", pkg.name.split("-").at(-1));
    mkdirSync(join(source, "dist"), { recursive: true });
    const manifest = {
      name: pkg.name,
      version: "0.0.0-development",
      repository: { type: "git", url: `git+${repository}.git` },
      publishConfig: { access: "public", provenance: true },
      files: ["dist", "LICENSE", "NOTICE.md"],
      exports: { ".": { import: "./dist/index.js" } },
      scripts: { prepack: "exit 1" },
    };
    writeFileSync(join(source, "package.json"), JSON.stringify(manifest));
    writeFileSync(join(source, "NOTICE.md"), placeholder);
    for (const file of ["README.md", "LICENSE", "dist/index.js"])
      writeFileSync(join(source, file), "fixture");
    chmodSync(join(source, "dist/index.js"), 0o600);
  }
  const archives = packPair(root, version);
  t.after(() => rmSync(dirname(archives[0].dir), { recursive: true, force: true }));
  for (const [index, pkg] of archives.entries()) {
    assert.deepEqual(JSON.parse(readFileSync(join(pkg.dir, "package.json"))), { private: true });
    assert.equal(pkg.name, pair[index].name);
    assert.equal(pkg.version, version);
    assert.equal(readFileSync(pkg.tarball).length > 0, true);
    assert.equal(
      readFileSync(join(pkg.dir, "source", "NOTICE.md"), "utf8"),
      archive + version + ".tar.gz",
    );
    const source = join(root, "packages", pkg.name.split("-").at(-1));
    assert.equal(readFileSync(join(source, "NOTICE.md"), "utf8"), placeholder);
    const original = JSON.parse(readFileSync(join(source, "package.json")));
    assert.equal(original.version, "0.0.0-development");
    assert.equal(statSync(join(source, "dist/index.js")).mode & 0o777, 0o600);
    assert.equal(statSync(join(pkg.dir, "source/dist/index.js")).mode & 0o777, 0o644);
    chmodSync(join(source, "dist/index.js"), 0o644);
  }
  const retry = packPair(root, version);
  t.after(() => rmSync(dirname(retry[0].dir), { recursive: true, force: true }));
  assert.deepEqual(
    retry.map((p) => p.integrity),
    archives.map((p) => p.integrity),
  );
  assert.throws(() => packPair(root, "1.2.3-beta"));
});

class FixtureCertificate {
  constructor(bytes) {
    this.subjectAltName = bytes.toString();
  }
}
function verified(pkg, commit = head, signer = `URI:${repository}/${path}@${main}`) {
  const predicateType = "https://slsa.dev/provenance/v1";
  const statement = {
    predicateType,
    subject: [
      {
        name: `pkg:npm/${pkg.name.replace("@", "%40")}@${version}`,
        digest: { sha512: Buffer.from(pkg.integrity.slice(7), "base64").toString("hex") },
      },
    ],
    predicate: {
      buildDefinition: {
        externalParameters: { workflow: { path, ref: main, repository } },
        resolvedDependencies: [{ uri: `git+${repository}@${main}`, digest: { gitCommit: commit } }],
      },
      runDetails: { builder: { id: "https://github.com/actions/runner/github-hosted" } },
    },
  };
  const payload = Buffer.from(JSON.stringify(statement)).toString("base64");
  const certificate = signer && { rawBytes: Buffer.from(signer).toString("base64") };
  const proof = {
    predicateType,
    bundle: { dsseEnvelope: { payload }, verificationMaterial: { certificate } },
  };
  return { missing: [], invalid: [], verified: [{ ...pkg, attestationBundles: [proof] }] };
}

function registry(visible) {
  return (name) => {
    const pkg = visible.find((item) => item.name === name);
    const versions = pkg ? { [version]: { dist: { integrity: pkg.integrity } } } : {};
    return { name, versions, "dist-tags": { latest: pkg ? version : "0.0.0-stage" } };
  };
}

test("a retry only publishes missing packages and rejects conflicts before any publication", async () => {
  for (const visible of [[], [pair[0]], [pair[1]], pair]) {
    const pending = await inspectPair(pair, head, registry(visible), verified, FixtureCertificate);
    assert.deepEqual(
      pending,
      pair.filter((pkg) => !visible.includes(pkg)),
    );
  }
  await assert.rejects(
    inspectPair(pair, head, registry([{ ...pair[1], integrity: "wrong" }]), verified),
    /Conflicting/,
  );
  await assert.rejects(
    inspectPair(pair, head, registry(pair), (pkg) => verified(pkg, "other"), FixtureCertificate),
    /provenance/,
  );
  await assert.rejects(
    inspectPair(pair, head, registry(pair), () => ({ verified: [] })),
    /provenance/,
  );
  await assert.rejects(
    inspectPair(pair, head, () => {
      throw new Error("unavailable");
    }),
    /unavailable/,
  );
});

test("an unfinished tag blocks the next release and only its original SHA may resume", () => {
  assert.equal(releaseAction({ head, mainHead: head }), "release");
  assert.equal(releaseAction({ head, mainHead: "new" }), "skip");
  assert.equal(releaseAction({ head, mainHead: "new", tagHead: head, complete: false }), "resume");
  assert.throws(
    () => releaseAction({ head, mainHead: head, tagHead: "old", complete: false }),
    /unfinished/,
  );
  assert.equal(releaseAction({ head, mainHead: head, tagHead: "old", complete: true }), "release");
  assert.equal(releaseAction({ head, mainHead: head, tagHead: head, complete: true }), "skip");
});

test("only an initial npm 404 is a registration skip", async () => {
  const response =
    (providerStatus, clientStatus = 200) =>
    (url) => {
      const name = decodeURIComponent(new URL(url).pathname.slice(1));
      const status = name.endsWith("-provider") ? providerStatus : clientStatus;
      return Response.json({ name, versions: {} }, { status });
    };
  assert.equal(await needsRegistration(undefined, response(200)), false);
  assert.equal(await needsRegistration(undefined, response(404)), true);
  assert.equal(await needsRegistration(undefined, response(404, 404)), true);
  assert.equal(await needsRegistration("v1.0.0", response(404)), false);
  await assert.rejects(needsRegistration(undefined, response(403, 404)), /HTTP 403/);
  await assert.rejects(needsRegistration(undefined, response(500)), /HTTP 500/);
  await assert.rejects(
    needsRegistration(undefined, () => Response.json({})),
    /Invalid/,
  );
  await assert.rejects(
    inspectPair(pair, head, () => null),
    /Missing npm registration/,
  );
});

test("the signing certificate must identify our main release workflow", () => {
  for (const signer of [null, `URI:${repository}/.github/workflows/ci.yml@${main}`]) {
    assert.throws(
      () => checkProvenance(pair[0], head, verified(pair[0], head, signer), FixtureCertificate),
      /signer/,
    );
  }
  assert.throws(() => checkProvenance(pair[0], head, verified(pair[0])));
});

test("an arbitrary tag cannot trigger publication on a fresh run or without the default-channel note", () => {
  const note = '{"channels":[null]}';
  checkRecovery("2", note);
  assert.throws(() => checkRecovery("1", note), /retry/);
  assert.throws(() => checkRecovery("2", ""), /retry/);
  assert.throws(() => checkRecovery("2", '{"channels":["next"]}'), /retry/);
});

const attestations = ["client", "provider"].map(
  (part) =>
    `https://registry.npmjs.org/-/npm/v1/attestations/@risu729%2frecludat-${part}@${version}`,
);

function publication(t, availability = () => 200) {
  const root = mkdtempSync(join(tmpdir(), "recludat-publication-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const packages = pair.map((pkg, index) => {
    const tarball = join(root, String(index));
    writeFileSync(tarball, pkg.name);
    return { ...pkg, tarball };
  });
  const pauses = [];
  const audits = [];
  const requests = [];
  const probes = [];
  const archiveSignals = new Map();
  const options = {
    pause(delay) {
      assert.deepEqual(audits, []);
      archiveSignals.clear();
      pauses.push(delay);
    },
    audit(pkg) {
      audits.push(pkg.name);
      return verified(pkg);
    },
    Certificate: FixtureCertificate,
    async request(url, settings) {
      assert.equal(settings.redirect, "error");
      assert.equal(settings.cache, "no-store");
      assert(!settings.method);
      assert(!settings.headers);
      assert(settings.signal instanceof AbortSignal);
      const target = new URL(url);
      assert.equal(target.origin, "https://registry.npmjs.org");
      const index = attestations.indexOf(url);
      if (index !== -1) {
        assert.equal(settings.credentials, "omit");
        assert.equal(settings.signal, archiveSignals.get(pair[index].name));
        const response = new Response("unverified", { status: availability(url, pauses.length) });
        probes.push({ url, cancel: t.mock.method(response.body, "cancel") });
        return response;
      }
      const name = decodeURIComponent(target.pathname.slice(1)).split("/-/")[0];
      assert(packages.some((pkg) => pkg.name === name));
      const filename = name.split("/")[1] + "-" + version + ".tgz";
      const tarball = `https://registry.npmjs.org/${name}/-/${filename}`;
      if (url === tarball) {
        assert.equal(settings.credentials, "omit");
        archiveSignals.set(name, settings.signal);
        requests.push("archive");
        return new Response(name);
      }
      assert.equal(url, "https://registry.npmjs.org/" + name.replaceAll("/", "%2f"));
      requests.push("metadata");
      const record = registry(pair)(name);
      record.versions[version].dist.tarball = tarball;
      record.versions[version].dist.attestations = { url: "https://example.invalid/ignored" };
      return Response.json(record);
    },
  };
  return { packages, pauses, audits, requests, probes, options };
}

test("release waits through partial listings and delayed archives before auditing each once", async (t) => {
  const { packages, pauses, audits, options } = publication(t);
  const serve = options.request;
  options.request = async (url, settings) => {
    if (url.endsWith("provider") && pauses.length < 5) {
      return Response.json(registry([])(pair[1].name));
    }
    if (url.endsWith(".tgz") && pauses.length < 7) {
      return new Response(null, { status: 404 });
    }
    return serve(url, settings);
  };
  await waitForPublication(packages, head, options);
  assert.deepEqual(pauses, Array(7).fill(30_000));
  assert.deepEqual(
    audits,
    pair.map((pkg) => pkg.name),
  );
});

test("both npm archives can be visible while one canonical attestation is pending", async (t) => {
  for (const delayed of attestations) {
    const { packages, pauses, audits, requests, probes, options } = publication(t, (url, attempt) =>
      url === delayed && !attempt ? 404 : 200,
    );
    await waitForPublication(packages, head, options);
    assert.deepEqual(pauses, [30_000]);
    assert.equal(requests.filter((kind) => kind === "archive").length, 4);
    for (const url of attestations) assert.equal(probes.filter((p) => p.url === url).length, 2);
    for (const probe of probes) assert.equal(probe.cancel.mock.callCount(), 1);
    assert.deepEqual(
      audits,
      pair.map((pkg) => pkg.name),
    );
  }
});

test("an attestation 404 uses the same finite budget and never triggers an early audit", async (t) => {
  const { packages, pauses, audits, probes, options } = publication(t, (url) =>
    url === attestations[0] ? 404 : 200,
  );
  await assert.rejects(waitForPublication(packages, head, options), /not both visible/);
  assert.deepEqual(pauses, Array(20).fill(30_000));
  assert.equal(probes.length, 42);
  assert.deepEqual(audits, []);
});

test("attestation errors other than a 404 stop publication immediately", async (t) => {
  for (const status of [201, 403, 429, 500, 503, null]) {
    const { packages, pauses, audits, options } = publication(t, (url) => {
      if (url === attestations[0]) return 404;
      if (!status) throw new Error("transport failed");
      return status;
    });
    const expected = status ? new RegExp(`HTTP ${status}`, "u") : /transport failed/;
    await assert.rejects(waitForPublication(packages, head, options), expected);
    assert.deepEqual(pauses, []);
    assert.deepEqual(audits, []);
  }
});

test("after a delayed attestation the release still checks bytes, signatures and source", async (t) => {
  for (const [kind, pkg, expected] of [
    ["archive", pair[0], /Unexpected npm bytes/],
    ["archive", pair[1], /Unexpected npm bytes/],
    ["signature", pair[0], /signature failed/],
    ["source", pair[1], /provenance/],
  ]) {
    const { packages, pauses, options } = publication(t, (_, attempt) => (attempt ? 200 : 404));
    const serve = options.request;
    options.request = (url, settings) =>
      kind === "archive" && pauses.length && url.includes(`${pkg.name}/-/`)
        ? new Response("different")
        : serve(url, settings);
    options.audit = (candidate) => {
      if (candidate.name !== pkg.name) return verified(candidate);
      if (kind === "signature") throw new Error("signature failed");
      return verified(candidate, "other");
    };
    await assert.rejects(waitForPublication(packages, head, options), expected);
    assert.deepEqual(pauses, [30_000]);
  }
});

test("the publication wait has a finite read-only retry budget", async (t) => {
  const { packages, pauses, audits, options } = publication(t);
  options.request = (url) =>
    Response.json(registry([])(decodeURIComponent(new URL(url).pathname.slice(1))));
  await assert.rejects(waitForPublication(packages, head, options), /not both visible/);
  assert.deepEqual(pauses, Array(20).fill(30_000));
  assert.deepEqual(audits, []);
});

test("publication rejects bad metadata, transport and archive bytes without retrying", async (t) => {
  for (const [kind, expected] of [
    ["origin", /Unexpected npm tarball/],
    ["conflict", /Conflicting npm release/],
    ["latest", /Conflicting npm release/],
    ["registration", /Missing npm registration/],
    ["status", /HTTP 503/],
    ["truncated", /Truncated/],
    ["different", /Unexpected npm bytes/],
    ["appended", /Unexpected npm bytes/],
    ["unsigned", /provenance/],
    ["wrong-source", /provenance/],
  ]) {
    const { packages, pauses, requests, options } = publication(t);
    const serve = options.request;
    options.request = async (url, settings) => {
      const response = await serve(url, settings);
      if (url.endsWith("client")) {
        const listing = await response.json();
        if (kind === "origin")
          listing.versions[version].dist.tarball = "https://example.invalid/invalid.tgz";
        if (kind === "conflict") listing.versions[version].dist.integrity = "wrong";
        if (kind === "latest") listing["dist-tags"].latest = "0.0.1";
        if (kind === "registration") return new Response(null, { status: 404 });
        return Response.json(listing);
      }
      if (url.includes("client/-/")) {
        if (kind === "status") return new Response(null, { status: 503 });
        if (kind === "truncated") return new Response(pair[0].name.slice(0, -1));
        if (kind === "different") return new Response("different");
        if (kind === "appended") return new Response(pair[0].name + "!");
      }
      return response;
    };
    if (kind === "unsigned") options.audit = () => ({ verified: [] });
    if (kind === "wrong-source")
      options.audit = (pkg) => verified(pkg, pkg.name.endsWith("-provider") ? "other" : head);
    await assert.rejects(waitForPublication(packages, head, options), expected);
    assert.equal(pauses.length, 0, kind);
    assert(requests.includes("metadata"));
  }
});
