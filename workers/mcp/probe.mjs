import { opened } from "../open.mjs";
import { check } from "../wire.mjs";

// Opens each private entrypoint, and Sync from Vault, without touching the
// account. The first refusal throws, so that the outcome of the scheduled run
// shows it.
export async function probe(env) {
  const legs = [
    [env.MANAGEMENT, env.READ_TOKEN],
    [env.CHANGES, env.WRITE_TOKEN],
    [env.OWNER_VAULT, env.ENROLL_VAULT_TOKEN],
    [env.OWNER_SYNC, env.ENROLL_SYNC_TOKEN],
  ];
  for (const [entrypoint, binding] of legs) await opened(entrypoint, binding, () => {});
  const [[reader, token]] = legs;
  check((await opened(reader, token, (vault) => vault.connected())) === true);
  // A token for one permission must not serve another.
  const refused = await opened(env.CHANGES, env.READ_TOKEN, () => false).catch(() => true);
  check(refused);
}
