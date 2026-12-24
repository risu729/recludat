// Sync keeps earlier item versions and Vault keeps change records for one year.
export const retention = 365 * 24 * 60 * 60 * 1000;

// An object has one alarm, for both a pending enrollment and the oldest kept
// row. Whichever is due first runs it, and each run schedules what remains.
export async function expireKept(kept, storage) {
  const next = kept.expire();
  if (next === null) return;
  const scheduled = await storage.getAlarm();
  if (scheduled === null || scheduled > next) await storage.setAlarm(next);
}
