import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";

const target = "wasm32-unknown-unknown";
const cargo = (...args) =>
  execFileSync("cargo", [...args, "--locked", "--offline"], {
    encoding: "utf8",
    maxBuffer: 32 * 1024 * 1024,
  });

// Metadata supplies source locations, but resolves features across the workspace.
// Use each binary's own target graph, excluding host tools and build dependencies.
function dependencies(crate) {
  const tree = cargo(
    "tree",
    "-p",
    crate,
    "--target",
    target,
    "--edges",
    "normal,no-proc-macro",
    "--prefix",
    "none",
    "--format",
    "{p}",
  );
  const labels = new Set(
    tree
      .trim()
      .split(/\r?\n/u)
      .slice(1)
      .map((line) => line.split(" ", 2).join(" ")),
  );
  const { packages } = JSON.parse(
    cargo("metadata", "--format-version", "1", "--filter-platform", target),
  );
  const selected = new Map();
  for (const pkg of packages) {
    const label = `${pkg.name} v${pkg.version}`;
    if (!labels.has(label)) continue;
    // The package's own LICENSE and NOTICE.md cover the crates of this repository.
    if (pkg.source === null) {
      labels.delete(label);
      continue;
    }
    if (selected.has(label)) throw new Error(`Ambiguous Cargo source for ${label}`);
    selected.set(label, pkg);
  }
  if (!labels.size || labels.size !== selected.size)
    throw new Error(`Incomplete Cargo metadata for ${crate}`);
  return [...labels].sort().map((label) => [label, selected.get(label)]);
}

const read = (file) => readFileSync(file, "utf8").replaceAll("\r\n", "\n").trim();
const comparable = (text) => text.replace(/\s+/gu, " ").replace(/[\u201c\u201d]/gu, '"');
function licenseFile(pkg, ...names) {
  const root = dirname(pkg.manifest_path);
  const file = names.map((name) => join(root, name)).find(existsSync);
  if (!file) throw new Error(`Missing license for ${pkg.name} ${pkg.version}`);
  return read(file);
}

// These are the reviewed choices for the locked SPDX expressions. Reject new
// expressions rather than dropping an obligation or silently relicensing a crate.
function choice(pkg) {
  switch (pkg.license) {
    case "MIT":
    case "MIT OR Apache-2.0":
    case "Apache-2.0 OR MIT":
    case "MIT/Apache-2.0":
    case "Unlicense OR MIT":
    case "BSD-2-Clause OR Apache-2.0 OR MIT":
    case "Zlib OR Apache-2.0 OR MIT":
      return "MIT";
    case "(MIT OR Apache-2.0) AND Unicode-3.0":
      return "MIT AND Unicode-3.0";
    case "Apache-2.0":
    case "Apache-2.0 OR BSL-1.0":
      return "Apache-2.0";
    case "BSD-3-Clause":
    case "Unicode-3.0":
      return pkg.license;
    case "GPL-3.0-only OR LicenseRef-Bitwarden-SDK":
      if (pkg.source.startsWith("git+https://github.com/bitwarden/sdk-internal.git?rev="))
        return "GPL-3.0-only";
  }
  throw new Error(`Review license for ${pkg.name} ${pkg.version}`);
}

// Additional attributions in source files compiled for this target. These
// paths come from the locked release's rustc dep-info. Never glob the Cargo
// build directory: it can also contain old versions, host tools and tests.
const credits = {
  "crypto-bigint": ["modular/safegcd"],
  "curve25519-dalek": ["edwards"],
  der: ["datetime"],
  "fancy-regex": ["analyze", "optimize"],
  icu_provider: ["marker"],
  idna: ["deprecated", "punycode", "uts46"],
  log: ["macros"],
  p384: ["arithmetic/field"],
  p521: ["arithmetic/field"],
  polyval: ["field_element/mul64"],
  predicates: ["ord"],
  rand: ["distr/slice", "distr/uniform", "seq/mod", "seq/iterator"],
  ryu: ["common"],
  schemars: ["_private/regex_syntax"],
  "tracing-subscriber": ["fmt/time/datetime"],
  url: ["host", "origin"],
  zerocopy: ["util/mod", "util/macro_util", "byte_slice", "byteorder", "pointer/transmute"],
};

function sourceNotices(pkg, include) {
  if (pkg.name === "regex-syntax") include(licenseFile(pkg, "src/unicode_tables/LICENSE-UNICODE"));
  // Both components carry permission notices inside the Rust source itself.
  const file = { "futures-channel": "mpsc/queue", "crypto-primes": "hazmat/libm" }[pkg.name];
  if (file) {
    const notice = licenseFile(pkg, `src/${file}.rs`).match(/Copyright [^]*?(?=\*\/)/u);
    if (!notice) throw new Error(`Review embedded notice for ${pkg.name}`);
    include(notice[0].replace(/^ \* ?/gmu, "").trim());
  }
  const lines = new Set();
  for (const path of ["lib", ...(credits[pkg.name] ?? [])]) {
    const source = join(dirname(pkg.manifest_path), "src", `${path}.rs`);
    if (path === "lib" && !existsSync(source)) continue;
    // Only musl's datetime code is used, not the other works in its credits.
    const header = read(source).split("Permission is hereby granted", 1)[0];
    for (const match of header.matchAll(/^\s*(?:\/\/+!?|\*)\s*(Copyright .+)/gmu)) {
      lines.add(match[1].split(" See the COPYRIGHT", 1)[0].trim());
    }
  }
  if (lines.size) include([...lines].join("\n"));
}

// Reviewed crates.io archives that ship no license file. Add a version only
// after checking that its archive still offers MIT or Apache-2.0.
const unlicensedArchives = new Set([
  "gloo-timers v0.4.0",
  "gloo-timers v0.4.1",
  "uuid-rng-internal v1.30.0",
]);

export function thirdPartyNotices(crate) {
  const graph = dependencies(crate);
  const texts = new Map();
  const entries = [];
  const mit = licenseFile(graph.find(([, pkg]) => pkg.name === "serde")[1], "LICENSE-MIT");
  const apache = graph.find(([, pkg]) => pkg.name === "ciborium");
  const apacheTerms = apache && licenseFile(apache[1], "LICENSE");
  for (const [label, pkg] of graph) {
    const links = new Set();
    function include(text) {
      const key = comparable(text);
      if (!key) throw new Error(`Empty notice for ${label}`);
      if (!texts.has(key)) texts.set(key, { id: texts.size + 1, text });
      const { id } = texts.get(key);
      links.add(`[${id}](#notice-${id})`);
    }
    let license = choice(pkg);
    // These reviewed archives declare both choices but omit license files.
    // Use the full Apache terms already present in the same dependency graph.
    const missingFiles =
      unlicensedArchives.has(label) &&
      ["MIT OR Apache-2.0", "Apache-2.0 OR MIT"].includes(pkg.license);
    if (missingFiles) license = "Apache-2.0";
    if (license.startsWith("MIT")) {
      const names = ["LICENSE-MIT", "LICENSE-MIT.md", "LICENSE_MIT", "LICENSE", "LICENSE.txt"];
      let document = licenseFile(pkg, ...names);
      if (pkg.name === "chrono") {
        const [intro, terms] = document.split("~~~~");
        document = `${intro.split("[1]:")[0].trim()}\n${terms}`.trim();
      }
      const start = document.indexOf("Permission is hereby granted");
      if (start < 0 || comparable(document.slice(start)) !== comparable(mit))
        throw new Error(`Review MIT terms for ${label}`);
      include(mit);
      const attribution = document.slice(0, start).trim();
      if (attribution) include(attribution);
    }
    if (license.endsWith("Unicode-3.0")) include(licenseFile(pkg, "LICENSE-UNICODE", "LICENSE"));
    if (license === "BSD-3-Clause") include(licenseFile(pkg, "LICENSE"));
    if (license === "Apache-2.0") {
      const terms = missingFiles ? apacheTerms : licenseFile(pkg, "LICENSE-APACHE", "LICENSE");
      // Some archives omit the optional sample appendix after the nine terms.
      if (
        !apacheTerms ||
        !terms.includes("END OF TERMS AND CONDITIONS") ||
        !comparable(apacheTerms).startsWith(comparable(terms))
      )
        throw new Error(`Review Apache terms for ${label}`);
      include(apacheTerms);
      if (missingFiles) include(pkg.authors.join("\n"));
    }
    if (license === "GPL-3.0-only") {
      const upstream = licenseFile(pkg, "../../LICENSE_GPL.txt");
      if (
        comparable(upstream) !==
        comparable(read(new URL("../LICENSE-GPL-3.0.txt", import.meta.url)))
      )
        throw new Error(`Review SDK license for ${label}`);
      links.add("[LICENSE](LICENSE)");
      include(licenseFile(pkg, "../../LICENSE"));
    }
    for (const file of ["AUTHORS", "COPYRIGHT", "NOTICE", "NOTICE.txt", "COPYING"]) {
      const path = join(dirname(pkg.manifest_path), file);
      if (existsSync(path)) include(read(path));
    }
    sourceNotices(pkg, include);
    entries.push(`- \`${label}\` — ${license} (${[...links].join(", ")})`);
  }
  const notices = [...texts.values()].map(
    ({ id, text }) => `### Notice ${id}\n\n\`\`\`text\n${text}\n\`\`\``,
  );
  return (
    [
      "## Third-party Rust components",
      "The following licenses apply to the WebAssembly dependencies. Shared terms appear once.",
      entries.join("\n"),
      ...notices,
    ].join("\n\n") + "\n"
  );
}
