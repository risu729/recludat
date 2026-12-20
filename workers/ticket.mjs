import { check, exact } from "./wire.mjs";

export const connectionId = "primary";
const lifetime = 240000;
export function generation(id) {
  check(
    typeof id === "string" &&
      /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u.test(id),
  );
}
export function newTicket(server) {
  check(server === "cloud-us" || server === "cloud-eu");
  return { id: crypto.randomUUID(), expiresAt: Date.now() + lifetime, server };
}
export function live(ticket, id) {
  exact(ticket, ["id", "expiresAt", "server"]);
  generation(id);
  check(ticket.id === id && (ticket.server === "cloud-us" || ticket.server === "cloud-eu"));
  const now = Date.now();
  check(
    Number.isSafeInteger(ticket.expiresAt) &&
      ticket.expiresAt > now &&
      ticket.expiresAt <= now + lifetime + 5000,
  );
}
export function binding(ticket, purpose) {
  live(ticket, ticket.id);
  check(typeof purpose === "string" && /^(?:stage|(?:relay|response)-[0-6])$/u.test(purpose));
  return JSON.stringify([
    "enroll-v1",
    connectionId,
    ticket.server,
    ticket.id,
    ticket.expiresAt,
    purpose,
  ]);
}
