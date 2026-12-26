import assert from "node:assert/strict";
import { test } from "node:test";
import { known, log, reported, timed } from "../workers/log.mjs";
import { check, concealed, dataOf, reasonOf, step, unavailable } from "../workers/wire.mjs";

const secret = "synthetic-secret";
const thrown = async (run) => {
  try {
    await run();
  } catch (error) {
    return error;
  }
  return assert.fail("Nothing was thrown");
};
function lines(t) {
  const written = [];
  for (const level of ["log", "error"])
    t.mock.method(console, level, (...args) => written.push([level, ...args]));
  return written;
}

test("A line names the kind of a foreign error and never its message", async (t) => {
  const written = lines(t);
  const errors = [
    [() => JSON.parse(secret), "SyntaxError"],
    [() => new URL(secret), "ERR_INVALID_URL"],
    [() => check(false, "stale snapshot"), "stale snapshot"],
    [() => check(false), "check failed"],
    [() => step("sync", () => JSON.parse(secret)), "sync: SyntaxError"],
    [() => step("sync", () => check(false, "status 503")), "sync: status 503"],
    [() => Promise.reject(secret), "not an error"],
    [() => Promise.reject("provider-refused"), "provider-refused"],
    [() => Promise.reject(Object.assign(new Error(secret), { remote: true })), "Error remote"],
    [() => Promise.reject(Object.assign(new Error(secret), { code: secret })), "Error"],
    [() => Promise.reject(Object.assign(new Error(secret), { name: secret })), "Error"],
    [() => dataOf({ ok: false, error: { code: "x", status: 4, item: secret } }), "x 4"],
    [() => dataOf(null), "no result"],
  ];
  for (const [run, reason] of errors) {
    const error = await thrown(run);
    log("test", { error });
    assert.deepEqual(written.pop(), ["error", { message: "test", error: reason }]);
    // The reason stays when the error is replaced on the way to the caller.
    const last = concealed(concealed(error));
    assert.equal(reasonOf(last), reason);
    assert.deepEqual([last.message, Object.keys(last), last.cause], ["unavailable", [], undefined]);
  }
  assert.deepEqual(written, []);
});

test("A timed operation writes one line, passes on its end and names only known operations", async (t) => {
  const written = lines(t);
  const outcome = ({ status }) => ({ status });
  const answer = { status: "done", value: secret };
  assert.equal(await timed("change", { operation: "move" }, async () => answer, outcome), answer);
  const [level, { ms, ...line }] = written.pop();
  assert.ok(Number.isSafeInteger(ms));
  assert.deepEqual(
    [level, line],
    ["log", { message: "change", operation: "move", status: "done" }],
  );
  const error = unavailable("not connected");
  const operations = reported("enrollment", { revoke: (id) => Promise.reject(id && error) });
  assert.equal(await thrown(() => operations.revoke(secret)), error);
  const [failed, { ms: time, ...rest }] = written.pop();
  assert.ok(failed === "error" && time >= 0);
  assert.deepEqual(rest, { message: "enrollment", operation: "revoke", error: "not connected" });
  assert.deepEqual(written, []);
  assert.deepEqual([known("move", ["move"]), known(secret, ["move"])], ["move", "other"]);
});
