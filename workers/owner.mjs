import { WorkerEntrypoint } from "cloudflare:workers";
import { check } from "./wire.mjs";

// This entrypoint is separate from the read-only management protocol.
// The public owner handler must validate the dedicated Access audience,
// subject, browser origin and CSRF headers before using this binding.
export function authorized(props, consumer, scope) {
  check(props?.consumer === consumer && props.scope === scope);
}
export function ownerEntry(state) {
  return class Owner extends WorkerEntrypoint {
    async open(token) {
      authorized(this.ctx.props, "recludat-owner", "enroll-v1");
      return await this.ctx.exports[state].getByName("primary").open("enroll-v1", token);
    }
  };
}
