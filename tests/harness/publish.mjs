// The comparison harness has no Sync. It publishes one verified snapshot through a
// test double of the authority for enrollment and revocation.
import { openVerified, validateRecord } from "../../workers/vault/operations.mjs";
import { identifier, sameStamp } from "../../workers/wire.mjs";

// Only the already authorized ciphertext and generation can be staged. The
// authority owns the atomic compare-and-publish and consumes the pending ticket.
export async function publish(control, openSnapshot, connectionId, stamp, ciphertext) {
  identifier(connectionId);
  const pending = await control.pending(connectionId);
  validateRecord(pending, connectionId);
  sameStamp(stamp, pending);
  const { provider } = await openVerified(openSnapshot, pending, ciphertext);
  provider.close();
  return (await control.commit(connectionId, stamp, pending.digest, ciphertext)) === true;
}
