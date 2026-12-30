// A private entrypoint gives its operations only in exchange for a token that
// identifies this Worker. Ask for a new token each time, and let the receiver
// release what it gave as soon as the work is done.
//
// `use` gets the operations before the receiver has answered. Its first call
// travels right behind the token and saves a round trip between the two Workers.
// The receiver still runs it only after it has accepted the token. Awaiting the
// operations tells that first, but not if the entrypoint forwards them (caller.mjs).
export async function opened(entrypoint, binding, use) {
  using operations = entrypoint.open(await binding.getToken());
  // A refusal fails the calls in `use`. Do not report it once more as unhandled.
  operations.catch(() => {});
  return await use(operations);
}
