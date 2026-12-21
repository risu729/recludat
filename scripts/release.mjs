import { execFileSync } from "node:child_process";
import { createHash, X509Certificate } from "node:crypto";
import {
  chmodSync,
  cpSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
import { setTimeout as wait } from "node:timers/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

const registry = "https://registry.npmjs.org/";
const repository = "https://github.com/risu729/recludat";
const workflow = ".github/workflows/release.yml";
const main = "refs/heads/main";
const parts = ["client", "provider"];

export function checkRun(env, head) {
  if (
    env.GITHUB_ACTIONS !== "true" ||
    env.GITHUB_EVENT_NAME !== "push" ||
    env.GITHUB_REF !== main ||
    env.GITHUB_REF_PROTECTED !== "true" ||
    env.GITHUB_WORKFLOW_REF !== `risu729/recludat/${workflow}@${main}` ||
    env.GITHUB_REPOSITORY !== "risu729/recludat" ||
    env.GITHUB_SERVER_URL !== "https://github.com" ||
    !env.GITHUB_REPOSITORY_ID ||
    !env.GITHUB_REPOSITORY_OWNER_ID ||
    !env.GITHUB_RUN_ID ||
    !env.GITHUB_RUN_ATTEMPT ||
    env.RUNNER_ENVIRONMENT !== "github-hosted" ||
    !/^[a-f0-9]{40}$/.test(head) ||
    env.GITHUB_SHA !== head ||
    env.GITHUB_WORKFLOW_SHA !== head ||
    !env.ACTIONS_ID_TOKEN_REQUEST_URL ||
    !env.ACTIONS_ID_TOKEN_REQUEST_TOKEN ||
    env.NPM_TOKEN ||
    env.NODE_AUTH_TOKEN ||
    env.NPM_ID_TOKEN
  )
    throw new Error("Expected the protected main release workflow with GitHub OIDC");
}

// Only pass the hosted runner's OIDC request and public provenance fields to
// npm publish. Run all npm commands outside the checkout with an empty home.
function npm(cwd, ...args) {
  const env = { PATH: process.env.PATH, HOME: cwd, CI: "true" };
  if (args[0] === "publish") {
    for (const key of [
      "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
      "ACTIONS_ID_TOKEN_REQUEST_URL",
      "GITHUB_ACTIONS",
      "GITHUB_EVENT_NAME",
      "GITHUB_REF",
      "GITHUB_REPOSITORY",
      "GITHUB_REPOSITORY_ID",
      "GITHUB_REPOSITORY_OWNER_ID",
      "GITHUB_RUN_ATTEMPT",
      "GITHUB_RUN_ID",
      "GITHUB_SERVER_URL",
      "GITHUB_SHA",
      "GITHUB_WORKFLOW_REF",
      "RUNNER_ENVIRONMENT",
    ])
      env[key] = process.env[key];
  }
  return execFileSync(
    "npm",
    [
      ...args,
      "--ignore-scripts",
      "--registry",
      registry,
      // Keep ancestor npm workspaces from redirecting this scope.
      "--prefix=.",
      "--userconfig",
      join(cwd, "user-config"),
      "--globalconfig",
      join(cwd, "global-config"),
    ],
    { cwd, env, encoding: "utf8", maxBuffer: 8 * 1024 * 1024 },
  );
}

export function packPair(root, version) {
  if (!/^\d+\.\d+\.\d+$/.test(version)) throw new Error("Invalid stable version");
  const work = mkdtempSync(join(tmpdir(), "recludat-release-"));
  return parts.map((part) => {
    const name = `@risu729/recludat-${part}`;
    const dir = join(work, part);
    const source = join(dir, "source");
    mkdirSync(source, { recursive: true });
    // An ancestor of the temporary directory may itself be an npm project.
    // Stop npm discovering a scoped registry or hooks in its .npmrc.
    writeFileSync(join(dir, "package.json"), JSON.stringify({ private: true }));
    for (const file of ["package.json", "README.md", "LICENSE", "NOTICE.md", "dist"]) {
      cpSync(join(root, "packages", part, file), join(source, file), { recursive: true });
    }
    // Tar headers include file modes. Normalize only these public copies so
    // a different checkout umask cannot change the integrity on a retry.
    for (const entry of readdirSync(source, { recursive: true, withFileTypes: true })) {
      if (entry.isDirectory()) continue;
      if (!entry.isFile()) throw new Error("Expected an ordinary package file");
      chmodSync(join(entry.parentPath, entry.name), 0o644);
    }
    const path = join(source, "package.json");
    const manifest = JSON.parse(readFileSync(path, "utf8"));
    const config = manifest.publishConfig;
    if (
      manifest.name !== name ||
      manifest.version !== "0.0.0-development" ||
      manifest.private ||
      manifest.repository?.url !== `git+${repository}.git` ||
      !manifest.files?.length ||
      config?.access !== "public" ||
      config.provenance !== true ||
      Object.keys(config).length !== 2
    )
      throw new Error(`Unexpected package metadata for ${name}`);
    const noticePath = join(source, "NOTICE.md");
    const notice = readFileSync(noticePath, "utf8");
    const archive = `${repository}/archive/refs/tags/v`;
    const placeholder = `${archive}${manifest.version}.tar.gz`;
    if (!notice.includes(placeholder)) throw new Error(`Missing source archive in ${name}`);
    writeFileSync(noticePath, notice.replaceAll(placeholder, `${archive}${version}.tar.gz`));
    manifest.version = version;
    writeFileSync(path, JSON.stringify(manifest, null, 2) + "\n");
    const [pack] = JSON.parse(npm(dir, "pack", source, "--json"));
    if (pack.name !== name || pack.version !== version || pack.files.length < 2) {
      throw new Error(`Unexpected archive for ${name}`);
    }
    const files = new Set(pack.files.map((entry) => entry.path));
    const targets = Object.values(manifest.exports).flatMap((entry) =>
      typeof entry === "string" ? [entry] : Object.values(entry),
    );
    for (const target of ["README.md", "LICENSE", "NOTICE.md", ...targets]) {
      if (!files.has(target.replace(/^\.\//, ""))) throw new Error(`Missing ${target} in ${name}`);
    }
    const tarball = join(dir, pack.filename);
    const digest = createHash("sha512").update(readFileSync(tarball)).digest();
    return { name, version, dir, tarball, integrity: `sha512-${digest.toString("base64")}` };
  });
}

export function checkProvenance(pkg, sha, audit, Certificate = X509Certificate) {
  const verified = audit.verified.find(
    (item) => item.name === pkg.name && item.version === pkg.version,
  );
  const predicate = "https://slsa.dev/provenance/v1";
  const proof = verified?.attestationBundles?.find((item) => item.predicateType === predicate);
  if (!proof || audit.invalid.length || audit.missing.length) {
    throw new Error(`Missing verified provenance for ${pkg.name}`);
  }
  // npm verifies the signature. Bind its signer to our workflow separately.
  const raw = proof.bundle.verificationMaterial?.certificate?.rawBytes;
  const signer = raw && new Certificate(Buffer.from(raw, "base64")).subjectAltName;
  if (signer !== `URI:${repository}/${workflow}@${main}`) {
    throw new Error(`Unexpected provenance signer for ${pkg.name}`);
  }
  const statement = JSON.parse(Buffer.from(proof.bundle.dsseEnvelope.payload, "base64"));
  const subject = statement.subject[0];
  const build = statement.predicate.buildDefinition;
  const origin = build.externalParameters.workflow;
  const source = build.resolvedDependencies[0];
  if (
    statement.predicateType !== predicate ||
    statement.subject.length !== 1 ||
    subject.name !== `pkg:npm/${pkg.name.replace("@", "%40")}@${pkg.version}` ||
    subject.digest.sha512 !== Buffer.from(pkg.integrity.slice(7), "base64").toString("hex") ||
    origin.repository !== repository ||
    origin.path !== workflow ||
    origin.ref !== main ||
    source.uri !== `git+${repository}@${main}` ||
    source.digest.gitCommit !== sha ||
    statement.predicate.runDetails.builder.id !== "https://github.com/actions/runner/github-hosted"
  )
    throw new Error(`Unexpected provenance for ${pkg.name}`);
}

// npm audit signatures verifies the registry and Sigstore signatures for the
// exact package selected by the dependency tree. Avoid installing any code.
function auditPublished(pkg) {
  const dir = join(pkg.dir, "audit");
  const dependency = join(dir, "node_modules", pkg.name);
  mkdirSync(dependency, { recursive: true });
  writeFileSync(
    join(dir, "package.json"),
    JSON.stringify({
      private: true,
      dependencies: { [pkg.name]: pkg.version },
    }),
  );
  writeFileSync(
    join(dependency, "package.json"),
    JSON.stringify({
      name: pkg.name,
      version: pkg.version,
    }),
  );
  return JSON.parse(npm(dir, "audit", "signatures", "--json", "--include-attestations"));
}

async function metadata(name, request = fetch) {
  const result = await request(registry + name.replaceAll("/", "%2f"), {
    redirect: "error",
    cache: "no-store",
    signal: AbortSignal.timeout(15000),
  });
  if (result.status === 404) return null;
  if (!result.ok) throw new Error(`Cannot read ${name} from npm (HTTP ${result.status})`);
  const record = await result.json();
  if (record.name !== name || !record.versions) throw new Error("Invalid npm response");
  return record;
}

// npm needs the workflow on main before it can be registered. Only a missing
// name on the first run is a setup condition. Read failures must still fail.
export async function needsRegistration(tag, request = fetch) {
  if (tag) return false;
  const records = await Promise.all(
    parts.map((part) => metadata(`@risu729/recludat-${part}`, request)),
  );
  return records.includes(null);
}

function matchingVersion(pkg, record) {
  if (!record) throw new Error(`Missing npm registration for ${pkg.name}`);
  const published = record.versions[pkg.version];
  if (!published) return undefined;
  if (published.dist?.integrity !== pkg.integrity || record["dist-tags"]?.latest !== pkg.version) {
    throw new Error(`Conflicting npm release for ${pkg.name}`);
  }
  return published;
}

export async function inspectPair(
  pair,
  sha,
  read = metadata,
  audit = auditPublished,
  Certificate = X509Certificate,
) {
  const missing = [];
  for (const pkg of pair) {
    if (!matchingVersion(pkg, await read(pkg.name))) missing.push(pkg);
    else checkProvenance(pkg, sha, audit(pkg), Certificate);
  }
  return missing;
}

async function publicationReady(pkg, record, request) {
  const published = matchingVersion(pkg, record);
  if (!published) return false;
  const filename = `${pkg.name.split("/")[1]}-${pkg.version}.tgz`;
  const url = `${registry}${pkg.name}/-/${filename}`;
  if (published.dist.tarball !== url) throw new Error(`Unexpected npm tarball for ${pkg.name}`);
  // Share the archive's deadline with the attestation availability check.
  const options = {
    redirect: "error",
    cache: "no-store",
    credentials: "omit",
    signal: AbortSignal.timeout(15000),
  };
  const response = await request(url, options);
  if (response.status === 404) {
    await response.body?.cancel();
    return false;
  }
  if (response.status !== 200) throw new Error(`HTTP ${response.status} reading ${pkg.name}`);
  const expected = readFileSync(pkg.tarball);
  let offset = 0;
  for await (const chunk of response.body) {
    if (!expected.subarray(offset, offset + chunk.length).equals(chunk))
      throw new Error(`Unexpected npm bytes for ${pkg.name}`);
    offset += chunk.length;
  }
  if (offset !== expected.length) throw new Error(`Truncated npm archive for ${pkg.name}`);

  // Use npm's fixed route for the local package and version. Only npm audit
  // verifies the attestations, so discard the body of this availability probe.
  const name = pkg.name.replaceAll("/", "%2f");
  const attestations = await request(
    `${registry}-/npm/v1/attestations/${name}@${pkg.version}`,
    options,
  );
  await attestations.body?.cancel();
  if (attestations.status === 404) return false;
  if (attestations.status !== 200)
    throw new Error(`HTTP ${attestations.status} reading attestations for ${pkg.name}`);
  return true;
}

// Version listings, tarballs and attestations propagate independently.
// Never retry a publish or failed verification in this read-only window.
export async function waitForPublication(
  pair,
  sha,
  { request = fetch, pause = wait, audit = auditPublished, Certificate } = {},
) {
  for (let attempt = 0; attempt <= 20; attempt++) {
    if (attempt) await pause(30_000);
    const ready = await Promise.all(
      pair.map(async (pkg) => publicationReady(pkg, await metadata(pkg.name, request), request)),
    );
    if (ready.every(Boolean)) {
      for (const pkg of pair) checkProvenance(pkg, sha, audit(pkg), Certificate);
      return;
    }
  }
  throw new Error("The npm packages are not both visible with their archives and attestations");
}

let prepared;

// semantic-release pushes the version tag between prepare and publish.
// A tag without its GitHub Release is our durable recovery point.
export async function prepare(_, { nextRelease }) {
  checkRun(process.env, nextRelease.gitHead);
  const pair = packPair(process.cwd(), nextRelease.version);
  const missing = await inspectPair(pair, nextRelease.gitHead);
  prepared = { pair, missing };
}

export async function publish(_, { nextRelease }) {
  checkRun(process.env, nextRelease.gitHead);
  const { pair, missing } = prepared;
  for (const pkg of missing) {
    console.log(`Publishing ${pkg.name}@${pkg.version}`);
    npm(pkg.dir, "publish", pkg.tarball, "--access", "public", "--provenance");
  }
  await waitForPublication(pair, nextRelease.gitHead);
}

// Someone may have merged another change while npm was propagating a
// publication. Only the original run may complete its own unfinished tag.
export function releaseAction({ head, mainHead, tagHead, complete }) {
  if (tagHead && !complete) {
    if (tagHead !== head)
      throw new Error("Re-run the unfinished tag's original Release workflow first");
    return "resume";
  }
  return head === mainHead && tagHead !== head ? "release" : "skip";
}

export function checkRecovery(attempt, note) {
  if (
    !Number.isSafeInteger(Number(attempt)) ||
    Number(attempt) < 2 ||
    note !== '{"channels":[null]}'
  ) {
    throw new Error("Expected a retry of a tagged default-channel semantic-release run");
  }
}
