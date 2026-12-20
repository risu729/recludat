// This file is bundled only for the isolated browser test. No human input.
import { v1Password } from "pateat/packages/bitwarden/src/__fixtures__/crypto";
import { createOwnerUnlock } from "../.build/owner.mjs";

const response = await fetch("/provider.wasm");
const module = await WebAssembly.compileStreaming(response);

globalThis.probe = async ({ grant, envelope, scenario }) => {
  let expired = false;
  const unlock = createOwnerUnlock(grant, envelope, {
    module,
    stage: (staged) => globalThis.syntheticVault(staged),
    now() {
      const current = expired ? grant.expiresAt : Date.now();
      if (scenario === "expire") expired = true;
      return current;
    },
  });
  // Calling the same function twice cannot consume a second attempt.
  return Promise.all([
    unlock(scenario === "wrong" ? "incorrect-synthetic-input" : v1Password),
    unlock(v1Password),
  ]);
};
