import { WorkerEntrypoint } from "cloudflare:workers";
let broken = false;
export class Provider extends WorkerEntrypoint {
  readEncrypted(id) {
    if (broken || id !== this.env.CONNECTION) throw new Error("Offline");
    return JSON.parse(this.env.ENCRYPTED);
  }
}
export default class Switch extends WorkerEntrypoint {
  fail() {
    broken = true;
  }
}
