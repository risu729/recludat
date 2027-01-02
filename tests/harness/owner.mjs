// Only for the separate, trusted owner page. Its host authenticates the grant
// independently and compiles the pinned SDK module from a trusted asset.
// No caller in a managed browser, Sync or a website receives this capability.
import { check, fingerprint, identifier } from "../../workers/wire.mjs";

async function derive(input) {
  const worker = new Worker(new URL("./unlock-worker.mjs", import.meta.url), { type: "module" });
  let timer;
  try {
    return await new Promise((resolve) => {
      timer = setTimeout(() => resolve(null), 30_000);
      worker.onerror = (event) => {
        event.preventDefault();
        resolve(null);
      };
      worker.onmessageerror = () => resolve(null);
      worker.onmessage = (event) => {
        // Only accept the browser's reply on this attempt's dedicated channel.
        if (
          event.origin !== "" ||
          event.source !== null ||
          !event.isTrusted ||
          event.currentTarget !== worker ||
          event.ports.length !== 0
        ) {
          resolve(null);
          return;
        }
        resolve(event.data);
      };
      worker.postMessage(input);
    });
  } finally {
    clearTimeout(timer);
    worker.terminate();
  }
}

// One attempt per function instance. The recipient must enforce identity,
// expiry, generation, single use across instances and atomic activation.
// The callback stages a user key for Vault. It receives no Sync token.
export function createOwnerUnlock(grant, envelope, { module, stage, now = Date.now }) {
  const { ownerId, nonce, keyGeneration, digest, binding, minimumSecurityVersion, expiresAt } =
    structuredClone(grant);
  const snapshot = structuredClone(envelope);
  let attempted = false;
  return async function unlock(password) {
    if (attempted) return false;
    attempted = true;
    try {
      identifier(ownerId);
      identifier(keyGeneration);
      check(typeof nonce === "string" && /^[0-9a-f]{32}$/u.test(nonce));
      check(Number.isSafeInteger(expiresAt) && now() < expiresAt);
      check([1, 2].includes(minimumSecurityVersion));
      check((await fingerprint(JSON.stringify(snapshot))) === digest);
      const enrollment = await derive({
        module,
        snapshot,
        binding,
        minimumSecurityVersion,
        password,
      });
      check(enrollment && now() < expiresAt);
      return (
        (await stage({
          ownerId,
          nonce,
          keyGeneration,
          digest,
          expiresAt,
          enrollment,
        })) === true
      );
    } catch {
      return false;
    }
  };
}
