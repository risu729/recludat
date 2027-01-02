import { execFileSync } from "node:child_process";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, relative } from "node:path";

const run = (command, ...args) =>
  execFileSync(command, args, { encoding: "utf8", maxBuffer: 32 * 1024 * 1024 });
const lines = (text) => text.replaceAll("\r\n", "\n").trim();
const oneLine = (text) => text.replace(/\s+/gu, " ").trim();
const read = (file) => lines(readFileSync(file, "utf8"));
const sdk = "git+https://github.com/bitwarden/sdk-internal.git?rev=";

// cargo-about selects the licenses in about.toml, refuses any other and reads
// the license files. It also names the crates that only expand macros.
function licenses(crate) {
  // It resolves every target and, offline, takes its texts from the crates.
  run("cargo", "fetch", "--locked", "--quiet");
  const args = ["--frozen", "--fail", "--format", "json", "-m", `crates/${crate}/Cargo.toml`];
  return JSON.parse(run("cargo-about", "generate", ...args));
}

// cargo-about gives the general text of a license if it does not recognize a
// file. Prefer the crate's own file, which also names the copyright holders.
function ownText(root, { id, text }, { authors }) {
  const files = readdirSync(root).filter((name) => /^LICENSE/iu.test(name));
  const family = id.split("-", 1)[0].toUpperCase();
  const named = files.filter((name) => name.toUpperCase().includes(family));
  // A file for another license, such as LICENSE-MIT for Unicode-3.0, is no answer.
  const [file, ...others] = named.length ? named : files;
  if (others.length || (file && !named.length && !/^LICENSE(?:\.\w+)?$/iu.test(file)))
    throw new Error(`Review the license files in ${root}`);
  if (file) return read(join(root, file));
  const filled = text.replace("<year> <copyright holders>", authors.join(", "));
  if (!authors.length || /<[a-z ]+>/u.test(filled))
    throw new Error(`Review the missing license file in ${root}`);
  return filled;
}

// As in "Copyright The Authors", "Portions copyright (c) 2015" and "(c) 2014".
const holder = /\bCopyright The\b|(?:\bcopyright\b|(?:^|\s)\(c\)\s).*\b(?:19|20)\d\d\b/iu;

// Files and comments that name further authors or licenses. cargo-about reads
// neither. This also covers source files that the target does not compile.
function furtherNotices(root) {
  const notices = new Set();
  const credited = new Set();
  const paths = readdirSync(root, { recursive: true, withFileTypes: true })
    .filter((entry) => entry.isFile())
    .map((entry) => relative(root, join(entry.parentPath, entry.name)).replaceAll("\\", "/"));
  for (const path of paths.sort()) {
    const inSource = path.startsWith("src/");
    const name = path.split("/").at(-1);
    if (
      (inSource || name === path) &&
      (/^(?:ACKNOWLEDG|AUTHORS|COPYING|COPYRIGHT|NOTICE)|THIRD.?PARTY/u.test(name) ||
        (inSource && name.startsWith("LICENSE")))
    )
      notices.add(read(join(root, path)));
    if (!inSource || !name.endsWith(".rs")) continue;
    for (const [comment] of read(join(root, path)).matchAll(
      /\/\*[^]*?\*\/|^[ \t]*\/\/.*(?:\n[ \t]*\/\/.*)*/gmu,
    )) {
      const text = comment.replace(/^[ \t]*(?:\/\/[/!]?|\/\*+|\*\/|\*) ?|\*\/$/gmu, "").trim();
      const holders = text.split("\n").filter((line) => holder.test(line));
      if (holders.length && /\b(?:Permission (?:is|to)|Redistribution)\b/u.test(text))
        notices.add(text);
      else for (const line of holders) credited.add(line.split(" See the COPYRIGHT", 1)[0].trim());
    }
  }
  if (credited.size) notices.add([...credited].join("\n"));
  return notices;
}

// The crates of this repository are covered by the package's own LICENSE. The
// GPL is there for the SDK, and only the provider is under it itself.
function checkTerms(crate, root, id, pkg) {
  if (id !== "GPL-3.0-only") {
    if (pkg.source === null && id !== "MIT") throw new Error(`Review the license of ${pkg.name}`);
    return;
  }
  const gpl = read(new URL("../LICENSE-GPL-3.0.txt", import.meta.url));
  if (
    crate !== "bw-client" ||
    (pkg.source === null
      ? pkg.name !== crate
      : !pkg.source.startsWith(sdk) ||
        oneLine(read(join(root, "../../LICENSE_GPL.txt"))) !== oneLine(gpl))
  )
    throw new Error(`Review the license of ${pkg.name} ${pkg.version}`);
}

export function thirdPartyNotices(crate) {
  const texts = new Map();
  const entries = new Map();
  function include({ links }, text) {
    const key = oneLine(text);
    if (!key) throw new Error("Empty notice");
    if (!texts.has(key)) texts.set(key, { id: texts.size + 1, text: lines(text) });
    const { id } = texts.get(key);
    links.add(`[${id}](#notice-${id})`);
  }
  for (const license of licenses(crate).licenses) {
    const { id, source_path: path } = license;
    for (const { crate: pkg } of license.used_by) {
      const root = dirname(pkg.manifest_path);
      checkTerms(crate, root, id, pkg);
      if (pkg.source === null) continue;
      const label = `${pkg.name} v${pkg.version}`;
      if (!entries.has(label)) entries.set(label, { root, ids: new Set(), links: new Set() });
      const entry = entries.get(label);
      if (entry.root !== root) throw new Error(`Two sources of ${label}`);
      entry.ids.add(id);
      if (id === "GPL-3.0-only") {
        entry.links.add("[LICENSE](LICENSE)");
        include(entry, read(join(root, "../../LICENSE")));
      } else if (!path) {
        include(entry, ownText(root, license, pkg));
      } else if (!path.endsWith(".rs")) {
        // A notice inside a source file is added below, without the code.
        include(entry, license.text);
      }
    }
  }
  const credits = [...entries]
    .sort(([a], [b]) => (a < b ? -1 : 1))
    .map(([label, entry]) => {
      for (const text of furtherNotices(entry.root)) include(entry, text);
      return `- \`${label}\` — ${[...entry.ids].sort().join(" AND ")} (${[...entry.links].join(", ")})`;
    });
  const notices = [...texts.values()].map(
    ({ id, text }) => `### Notice ${id}\n\n\`\`\`text\n${text}\n\`\`\``,
  );
  return (
    [
      "## Third-party Rust components",
      "The following licenses apply to the WebAssembly dependencies and to the macros that they use. A text that several components share appears once.",
      credits.join("\n"),
      ...notices,
    ].join("\n\n") + "\n"
  );
}
