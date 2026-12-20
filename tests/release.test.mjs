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
