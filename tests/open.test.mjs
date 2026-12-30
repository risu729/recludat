import assert from "node:assert/strict";
import { test } from "node:test";
import { opened } from "../workers/open.mjs";

const binding = { getToken: async () => "token" };

// Behaves like the pending promise that a Worker gets from a remote call: it has
// the methods of the later result.
function entrypoint(answer) {
  const seen = [];
  const { promise, resolve, reject } = Promise.withResolvers();
  const open = (token) => {
    seen.push("open " + token);
    return Object.assign(promise, {
      read: async (value) => {
        seen.push("read " + value);
        await promise;
        return value;
      },
      [Symbol.dispose]: () => seen.push("released"),
    });
  };
  return { open, seen, accept: () => resolve(answer), refuse: () => reject(new Error("refused")) };
}

test("The first operation does not wait for the answer to the token", async () => {
  const remote = entrypoint({});
  const read = opened(remote, binding, (operations) => operations.read("account"));
  await new Promise(setImmediate);
  assert.deepEqual(remote.seen, ["open token", "read account"]);
  remote.accept();
  assert.equal(await read, "account");
  assert.deepEqual(remote.seen, ["open token", "read account", "released"]);
});

test("A refused token fails the work and leaves no second report", async () => {
  const reported = [];
  const note = (error) => reported.push(error);
  process.on("unhandledRejection", note);
  try {
    const remote = entrypoint({});
    const read = opened(remote, binding, async (operations) => {
      await operations;
      return "started";
    });
    // Nothing in this work looks at the answer.
    const unread = entrypoint({});
    const late = opened(unread, binding, () => new Promise((resolve) => setTimeout(resolve, 5)));
    remote.refuse();
    unread.refuse();
    await assert.rejects(read, /refused/u);
    await late;
    assert.deepEqual(reported, []);
  } finally {
    process.off("unhandledRejection", note);
  }
});
