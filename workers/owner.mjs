import { WorkerEntrypoint } from "cloudflare:workers";
import { check } from "./wire.mjs";

// This entrypoint is separate from the read-only management protocol.
// The public owner handler must validate the dedicated Access audience,
// subject, browser origin and CSRF headers before using this binding.
export function authorized(props, consumer, scope) {
  check(props?.consumer === consumer && props.scope === scope);
}
export function registration(ctx, role) {
  authorized(ctx.props, "recludat-owner", "enroll-v1");
  return (role === "sync" ? ctx.exports.SyncState : ctx.exports.VaultState).getByName("primary");
}
export function ownerEntry(role) {
  return class Owner extends WorkerEntrypoint {
    #account() {
      return registration(this.ctx, role);
    }
    async probe(token) {
      try {
        return (await this.#account().probe("enroll-v1", token)) === true;
      } catch {
        return false;
      }
    }
    async status() {
      try {
        return await this.#account().status();
      } catch {
        return null;
      }
    }
    async begin(expected, ticket) {
      try {
        return await this.#account().begin(expected, ticket);
      } catch {
        return null;
      }
    }
    async stage(id, payload) {
      try {
        return (await this.#account().stage(id, payload)) === true;
      } catch {
        return false;
      }
    }
    async revoke(id) {
      try {
        return (await this.#account().revoke(id)) === true;
      } catch {
        return false;
      }
    }
  };
}
