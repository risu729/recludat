// The lines that the Workers add to Workers Logs (docs/logs.md). Give them only
// what Recludat made up itself: fixed names, times, numbers and the IDs of
// Workers. Nothing that the vault holds, a caller sends or the provider answers
// belongs here, and neither does an ID of an item.
import { reasonOf } from "./wire.mjs";

/** Writes one line. With `error` it counts as a failure and gives the reason. */
export function log(message, { error, ...fields } = {}) {
  const line = { message, ...fields };
  if (error === undefined) console.log(line);
  else console.error({ ...line, error: reasonOf(error) });
}

/** A name that a caller sent, only if it is one of ours. */
export const known = (name, names) => (names.includes(name) ? name : "other");

/**
 * Runs one operation and writes how it ended and how long it took. `outcome`
 * picks what the line says about the answer.
 */
export async function timed(message, fields, run, outcome = () => ({})) {
  const start = Date.now();
  try {
    const answer = await run();
    log(message, { ...fields, ...outcome(answer), ms: Date.now() - start });
    return answer;
  } catch (error) {
    log(message, { ...fields, ms: Date.now() - start, error });
    throw error;
  }
}

/** How a change ended, for its line. */
export const outcomeOf = ({ status, reason }) => (reason ? { status, reason } : { status });

/** The same operations, each of which writes such a line with its name. */
export function reported(message, operations) {
  const wrap = ([operation, run]) => [
    operation,
    (...args) => timed(message, { operation }, () => run(...args)),
  ];
  return Object.fromEntries(Object.entries(operations).map(wrap));
}
