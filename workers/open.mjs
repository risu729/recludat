// A private entrypoint gives its operations only in exchange for a token that
// identifies this Worker. Ask for a new token each time, and let the receiver
// release what it gave as soon as the work is done.
export async function opened(entrypoint, binding, use) {
  using operations = await entrypoint.open(await binding.getToken());
  return await use(operations);
}
