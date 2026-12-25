import { check } from "../wire.mjs";

// Asks each private entrypoint whether it recognizes this Worker by its token.
// No answer depends on the vault, and nothing in it is read. The legs run in a
// fixed order and the first failure throws, so that the outcome of the
// scheduled run and the calls that it made show which leg failed.
export async function probe(env) {
  const legs = [
    [env.MANAGEMENT, env.READ_TOKEN],
    [env.CHANGES, env.WRITE_TOKEN],
    [env.OWNER_VAULT, env.ENROLL_VAULT_TOKEN],
    [env.OWNER_SYNC, env.ENROLL_SYNC_TOKEN],
  ];
  for (const [entrypoint, binding] of legs)
    check((await entrypoint.probe(await binding.getToken())) === true);
  // A token for one permission must not serve another.
  check((await env.CHANGES.probe(await env.READ_TOKEN.getToken())) === false);
}
