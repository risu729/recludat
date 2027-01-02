import { check, exact, serverEnvironment } from "./wire.mjs";

export const connectionId = "primary";
// The owner has this long for the whole sign-in.
const lifetime = 240_000;
export function generation(id) {
  check(
    typeof id === "string" &&
      /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u.test(id),
  );
}
export function newTicket(server) {
  serverEnvironment(server);
  return { id: crypto.randomUUID(), expiresAt: Date.now() + lifetime, server };
}
export function live(ticket, id) {
  exact(ticket, ["id", "expiresAt", "server"]);
  generation(id);
  serverEnvironment(ticket.server);
  check(ticket.id === id);
  const now = Date.now();
  check(
    Number.isSafeInteger(ticket.expiresAt) &&
      ticket.expiresAt > now &&
      ticket.expiresAt <= now + lifetime + 5000,
  );
}
