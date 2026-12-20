// Test double only. The app build excludes this Worker. Keep an immutable
// generation separate from the authority that can revoke it.
import { WorkerEntrypoint } from "cloudflare:workers";
let active;
let pending;
let revoked = false;
let used = false;
let duringConfirm = false;
let failNextCommit = false;
let interruptedCommits = 0;
const read = (env) => JSON.parse(env.FIXTURE);
function same(row, id, stamp, digest) {
  return (
    !revoked &&
    row?.connectionId === id &&
    row.snapshotId === stamp.snapshotId &&
    row.keyGeneration === stamp.keyGeneration &&
    row.digest === digest
  );
}
export class Control extends WorkerEntrypoint {
  begin(id) {
    active = undefined;
    pending = undefined;
    const record = read(this.env);
    if (revoked || id !== record.connectionId) return false;
    if (!used) pending = record;
    return true;
  }
  pending(id) {
    return pending?.connectionId === id && !revoked ? pending : null;
  }
  commit(id, stamp, digest, ciphertext) {
    if (used || !same(pending, id, stamp, digest)) return false;
    if (failNextCommit) {
      interruptedCommits++;
      failNextCommit = false;
      pending = undefined;
      throw new Error("Simulated interruption before publication");
    }
    active = { ...pending, ciphertext };
    pending = undefined;
    used = true;
    return true;
  }
  current(id) {
    return active?.connectionId === id && !revoked ? active : null;
  }
  confirm(id, stamp, digest) {
    return !duringConfirm && same(active, id, stamp, digest);
  }
}
export default class Scenario extends WorkerEntrypoint {
  revoke() {
    revoked = true;
  }
  interrupt() {
    duringConfirm = true;
  }
  stopBeforePublication() {
    failNextCommit = true;
  }
  interrupted() {
    return interruptedCommits;
  }
  restoreOldData() {
    active = { ...read(this.env), ciphertext: this.env.OLD };
  }
}
