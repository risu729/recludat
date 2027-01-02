import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { test } from "node:test";
import { pathToFileURL } from "node:url";

// The test runner bundles this file. Resolve the native build tool at run time.
const { buildSync } = createRequire(import.meta.url)("esbuild");
const sdk = "@bitwarden/sdk-internal";

async function consumer(t, part, license, entries) {
  const cwd = mkdtempSync(join(tmpdir(), "recludat-consumer-"));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  const source = resolve("packages", part);
  const name = "@risu729/recludat-" + part;
  const [pack] = JSON.parse(
    execFileSync("npm", ["pack", source, "--offline", "--ignore-scripts", "--json", "--prefix=."], {
      cwd,
      env: { PATH: process.env.PATH, HOME: cwd, CI: "true" },
      encoding: "utf8",
    }),
  );
  assert.equal(pack.name, name);
  const root = join(cwd, "node_modules", name);
  mkdirSync(root, { recursive: true });
  execFileSync("tar", ["-xzf", pack.filename, "--strip-components=1", "-C", root], { cwd });
  const manifest = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
  assert.equal(manifest.name, name);
  assert.equal(manifest.license, license);
  assert.ok(!manifest.private && manifest.publishConfig.access === "public");
  assert.deepEqual(
    Object.keys(manifest.exports).sort(),
    [...entries, "./wasm", "./package.json"].sort(),
  );
  const paths = pack.files.map(({ path }) => path);
  const documents = ["LICENSE", "NOTICE.md", "README.md", "package.json"];
  for (const file of documents) assert.ok(paths.includes(file), file);
  const notice = readFileSync(join(root, "NOTICE.md"), "utf8");
  assert.match(notice, /archive\/refs\/tags\/v0\.0\.0-development\.tar\.gz/u);
  assert.match(notice, /wasm-bindgen v/u);
  assert.doesNotMatch(notice, /<(?:year|copyright holders|owner)>|\r/u);
  assert.equal(notice.includes("GPL-3.0-only"), part === "provider");
  assert.equal(notice.includes("bitwarden-core v"), part === "provider");
  for (const entry of entries) {
    const { types, import: esm } = manifest.exports[entry];
    assert.ok(paths.includes(types.slice(2)) && paths.includes(esm.slice(2)), entry);
  }
  assert.deepEqual(
    paths.filter((path) => path.endsWith(".wasm")),
    [manifest.exports["./wasm"].slice(2)],
  );
  for (const path of paths) {
    if (documents.includes(path)) continue;
    assert.match(path, /^dist\/(?:[\w-]+\/)*[\w-]+\.(?:js|d\.ts|wasm)$/u);
    assert.doesNotMatch(
      path,
      /\/(?:__fixtures__|__tests__|tests?|fixtures?|secrets?|private)[/.]/u,
    );
    if (path.endsWith(".wasm")) {
      const module = readFileSync(join(root, path));
      assert.ok(!module.includes(process.cwd() + "/"), path);
      if (process.env.CARGO_HOME && process.env.CARGO_HOME !== "/cargo") {
        assert.ok(!module.includes(process.env.CARGO_HOME + "/"), path);
      }
      continue;
    }
    const text = readFileSync(join(root, path), "utf8");
    // Never include file contents in an assertion failure.
    assert.ok(
      !/(?:__fixtures__|\.reference\/|@pateat\/|-----BEGIN [^\n]*PRIVATE KEY)/u.test(text),
      path,
    );
    if (path.endsWith(".d.ts"))
      assert.ok(!/@bitwarden\/|bw_client\.js|credential_client\.js/u.test(text), path);
  }

  // Offline install from the lockfile. Omit the SDK deliberately so no public
  // declaration or ordinary ESM entrypoint can depend on it being present.
  if (part === "client") assert.deepEqual(manifest.dependencies ?? {}, {});
  function link(dependency) {
    assert.ok(Object.hasOwn(manifest.dependencies, dependency));
    const target = join(cwd, "node_modules", dependency);
    mkdirSync(dirname(target), { recursive: true });
    symlinkSync(join(source, "node_modules", dependency), target, "dir");
  }
  for (const dependency of Object.keys(manifest.dependencies ?? {})) {
    if (dependency !== sdk) link(dependency);
  }
  const specifier = (entry) => name + entry.slice(1);
  const types = entries.map((entry, i) => `export * as api${i} from "${specifier(entry)}";`);
  writeFileSync(join(cwd, "types.mts"), types.join("\n"));
  execFileSync(
    resolve("node_modules/.bin/tsc"),
    ["--noEmit", "--strict", "--module", "NodeNext", "--target", "esnext", "types.mts"],
    { cwd, stdio: "inherit" },
  );

  // Resolve as an ESM consumer outside the checkout, including the wasm asset.
  const loader = join(cwd, "consumer.mjs");
  writeFileSync(loader, "export const locate = (id) => import.meta.resolve(id);");
  const { locate } = await import(pathToFileURL(loader).href);
  assert.throws(() => locate(name + "/dist/index.js"), { code: "ERR_PACKAGE_PATH_NOT_EXPORTED" });
  const module = new WebAssembly.Module(readFileSync(new URL(locate(name + "/wasm"))));
  return { cwd, name, module, link, load: (suffix = "") => import(locate(name + suffix)) };
}

function browserBundle({ cwd, name }, suffixes) {
  const { metafile } = buildSync({
    absWorkingDir: cwd,
    stdin: {
      contents: suffixes
        .map((suffix, i) => `export * as api${i} from "${name}${suffix}";`)
        .join("\n"),
      resolveDir: cwd,
    },
    bundle: true,
    format: "esm",
    platform: "browser",
    loader: { ".wasm": "file" },
    outdir: "out",
    metafile: true,
    write: false,
  });
  return metafile;
}

function lightBundle(pkg, suffixes) {
  const metafile = browserBundle(pkg, suffixes);
  assert.ok(!Object.keys(metafile.outputs).some((path) => path.endsWith(".wasm")));
  for (const path of Object.keys(metafile.inputs)) {
    assert.doesNotMatch(
      path,
      /sdk-internal|bw_client|\/(?:transport|local-crypto|auth-crypto|browser-sdk|vault)\.js$/u,
    );
  }
}

test("Packed standalone client verifies catalog replies with its own WASM", async (t) => {
  const pkg = await consumer(t, "client", "MIT", ["."]);
  lightBundle(pkg, [""]);
  const { createClient, initSync } = await pkg.load();
  initSync({ module: pkg.module });
  const account = { connectionId: "local", userId: "fixture" };
  const stamp = { snapshotId: "current", keyGeneration: "epoch" };
  const uriContext = { defaultMatch: 0, equivalentDomains: [] };
  const result = { kind: "page", offset: 0, total: 0, items: [], uriContext };
  let stale = false;
  const client = createClient({
    ...account,
    async exchange(raw) {
      const { id, v } = JSON.parse(raw);
      return JSON.stringify({ v, id: stale ? "wrong" : id, ...account, stamp, result });
    },
  });
  assert.deepEqual(await client.catalog(), { ...account, ...stamp, items: [], uriContext });
  stale = true;
  await assert.rejects(client.catalog(), /unavailable/u);
});

test("Packed provider separates public metadata, WebAuthn and the Vault WASM", async (t) => {
  const pkg = await consumer(t, "provider", "GPL-3.0-only", [
    ".",
    "./browser-sdk",
    "./metadata",
    "./vault",
    "./webauthn",
    "./field-evidence",
  ]);
  lightBundle(pkg, ["/metadata", "/webauthn", "/field-evidence"]);
  const provider = await pkg.load();
  assert.equal(
    provider.bitwardenEndpoints({
      connectionId: "local",
      environment: { kind: "cloud", region: "eu" },
    }).apiUrl,
    "https://api.bitwarden.eu",
  );
  const { vaultDisplayLabel } = await pkg.load("/metadata");
  assert.equal(vaultDisplayLabel(null, "Sample"), "Sample");
  const { resolveRpId } = await pkg.load("/webauthn");
  assert.equal(resolveRpId("https://login.example.org", "example.org").ok, true);
  const { cipherFieldEvidence } = await pkg.load("/field-evidence");
  assert.match(
    (await cipherFieldEvidence({ fields: [] })).evidence,
    /^bitwarden-v1:sha256:[a-f0-9]{64}$/u,
  );
  const vault = await pkg.load("/vault");
  vault.initSync({ module: pkg.module });
  await assert.rejects(vault.openSnapshot("{}"));

  // The extension-only loader resolves a local SDK asset with a bundler.
  pkg.link(sdk);
  const { outputs } = browserBundle(pkg, ["/browser-sdk"]);
  assert.equal(Object.keys(outputs).filter((path) => path.endsWith(".wasm")).length, 1);
});
