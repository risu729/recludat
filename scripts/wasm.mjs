import { execFileSync } from "node:child_process";
import { homedir } from "node:os";
import { resolve } from "node:path";

// Rust can retain absolute file names in release binaries, including Cargo's
// checkout path. Normalize those paths before packaging or retrying a release.
// Use Cargo's encoded form so that paths containing spaces are one argument.
const target = "wasm32-unknown-unknown";
const cargoHome = resolve(process.env.CARGO_HOME ?? resolve(homedir(), ".cargo"));
const flags = [
  `--remap-path-prefix=${process.cwd()}=/recludat`,
  `--remap-path-prefix=${cargoHome}=/cargo`,
];
execFileSync("cargo", ["build", "--locked", "--release", "--target", target, "--workspace"], {
  stdio: "inherit",
  env: { ...process.env, CARGO_ENCODED_RUSTFLAGS: flags.join("\u001f") },
});
for (const name of ["bw_client", "credential_client"]) {
  execFileSync(
    "wasm-bindgen",
    [
      "--target",
      "web",
      "--remove-name-section",
      "--remove-producers-section",
      "--out-dir",
      ".build",
      `target/${target}/release/${name}.wasm`,
    ],
    { stdio: "inherit" },
  );
  // The module lists the WebAssembly features that the compiler used, and
  // wasm-opt allows exactly those. wasm-bindgen has removed every name.
  const wasm = `.build/${name}_bg.wasm`;
  execFileSync("wasm-opt", ["-Oz", wasm, "--output", wasm], { stdio: "inherit" });
}
