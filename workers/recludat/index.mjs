import { DurableObject, WorkerEntrypoint } from "cloudflare:workers";
import { authorize } from "../access.mjs";
import { calledBy, grant } from "../caller.mjs";
import { createApp } from "../http.mjs";
import { loginWorkers } from "../login-workers.mjs";
import { migrate } from "../schema.mjs";
import { AccountStore } from "../state.mjs";
import { Alarm } from "../alarm.mjs";
import { initSync, openSnapshot, prepareChange } from "../../packages/provider/src/vault.ts";
import module from "../../.build/bw_client_bg.wasm";
import { known, log, outcomeOf, timed } from "../log.mjs";
import { operations as changeOperations } from "../requests.mjs";
import { Account } from "../vault/account.mjs";
import { changeAccount } from "../vault/changes.mjs";
import { readHistory, readItem } from "../vault/history.mjs";
import { takeOver } from "../vault/former.mjs";
import { createHost, hostOperations } from "../vault/host.mjs";
import { Journal } from "../vault/journal.mjs";
import { collect, loginRequest, readLogin, sign, signRequest } from "../vault/login.mjs";
import { manage } from "../vault/management.mjs";
import { createOwner } from "../vault/owner.mjs";
import { readReceipts, Receipts } from "../vault/receipts.mjs";
import { Settling } from "../vault/settling.mjs";
import { VersionStore } from "../vault/versions.mjs";
import { check, unavailable } from "../wire.mjs";

initSync({ module });
const readOperations = ["changes", "folders", "history", "item", "search"];
// Near Lustret's browsers. The hint counts only when an object is first used, so a
// move takes a new name, and the owner has to enroll again.
const place = "apac-ne";
const vaultOf = ({ exports }) => exports.Vault.getByName(place, { locationHint: place });

// Everything that lasts. Each public method takes a proof of its caller and checks it
// first: the owner's sign-in from Access, or the OIDC token of another Worker. Other
// code can reach this object without the code in front of it, so that proves nothing
// here. Every method without `#` can be called from outside.
export class Vault extends DurableObject {
  #store;
  #account;
  #journal;
  #versions;
  #receipts;
  #host;
  #owner;
  #alarm;
  #settling;
  /** What a change needs of this object. */
  #changing;
  constructor(ctx, env) {
    super(ctx, env);
    const { storage } = ctx;
    migrate(storage);
    this.#store = new AccountStore(storage, env.PROTECTION_KEY);
    this.#account = new Account(this.#store, {
      openSnapshot,
      onRead: () => void this.#settling.resume(),
    });
    this.#journal = new Journal(storage, env.PROTECTION_KEY);
    this.#versions = new VersionStore(storage, env.PROTECTION_KEY);
    this.#receipts = new Receipts(storage, env.PROTECTION_KEY);
    this.#alarm = new Alarm(storage, [
      () => this.#store.expire(),
      () => this.#versions.expire(),
      () => this.#receipts.expire(),
      () => this.#settling.next(),
    ]);
    const alarm = { schedule: () => this.#alarm.run(), follow: () => this.#alarm.follow() };
    const deps = { store: this.#store, account: this.#account, openSnapshot };
    const kept = { journal: this.#journal, versions: this.#versions, receipts: this.#receipts };
    this.#changing = { ...deps, ...kept, ...alarm, prepareChange };
    this.#settling = new Settling(storage, this.#changing);
    this.#host = createHost(deps);
    this.#owner = createOwner({
      ...deps,
      ...kept,
      ...alarm,
      storage,
      takeOver: () => this.#takeOver(),
      fetch: globalThis.fetch.bind(globalThis),
    });
  }
  // The history of the three former Workers. Two open pages share one copy. A failure
  // is in the logs, and the page shows what is here.
  #taking;
  #takeOver() {
    const { FORMER, FORMER_TOKEN } = this.env;
    if (!FORMER) return;
    const open = async () => FORMER.open(await FORMER_TOKEN.getToken());
    const kept = { storage: this.ctx.storage, versions: this.#versions, receipts: this.#receipts };
    this.#taking ??= (async () => {
      try {
        if (await takeOver({ ...kept, open })) await this.#alarm.follow();
      } catch {
        // The next opened page continues.
      } finally {
        this.#taking = undefined;
      }
    })();
    return this.#taking;
  }
  async #signedIn(jwt, application) {
    const status = await authorize(jwt, this.env, application);
    if (status === 200) return;
    // Nobody gets here through the router.
    log("caller refused", { audience: application, status });
    throw unavailable("not signed in");
  }
  // Which of these Workers holds the token, or undefined. The scope names the
  // audience and with it the permission.
  #caller(token, scope, workers) {
    const audience = "recludat/" + scope;
    return calledBy(token, { account: this.env.ACCOUNT_ID, workers, audience });
  }
  /** One read for a tool, or null if it failed. */
  async read(jwt, request) {
    await this.#signedIn(jwt, "tools");
    try {
      const operation = known(request.op, readOperations);
      return await timed("read", { operation }, () => this.#answer(request));
    } catch {
      return null;
    }
  }
  async #answer(request) {
    if (request.op === "changes")
      return await readReceipts({ store: this.#store, receipts: this.#receipts }, request);
    const answer = { history: readHistory, item: readItem }[request.op] ?? manage;
    const confirm = (state) => this.#account.confirm(state);
    return await this.#account.use((state) =>
      answer({ state, confirm, versions: this.#versions, openSnapshot }, request),
    );
  }

  /** One change for a tool, or null if nobody can tell how it ended. */
  async change(jwt, request) {
    await this.#signedIn(jwt, "tools");
    try {
      const operation = known(request?.op, changeOperations);
      const run = () => changeAccount(this.#changing, request);
      return await timed("change", { operation }, run, outcomeOf);
    } catch {
      return null;
    }
  }

  /** One operation of the owner page, which has a sign-in of its own. */
  async owner(jwt, message) {
    await this.#signedIn(jwt, "enrollment");
    return await this.#owner(message);
  }

  /** One operation of a browser host. A failure is null. */
  async browser(token, operation, ...args) {
    check(await this.#caller(token, "browser-v1", [this.env.LUSTRET_WORKER_ID]));
    if (operation === "end") return this.#host.end(...args);
    check(operation === "session" || operation === "request");
    const name = operation === "request" ? known(args[1]?.op, hostOperations) : operation;
    return await timed("browser", { operation: name }, () => this.#host[operation](...args)).catch(
      () => null,
    );
  }

  // What the owner released to a Worker outside Recludat, or a reason.
  login(token, input) {
    return this.#released("login", token, collect, loginRequest(input));
  }
  assertion(token, input, options) {
    return this.#released("assertion", token, sign, signRequest(input, options));
  }
  async #released(operation, token, answer, request) {
    if (!request) {
      log("login request not valid", { operation });
      return { status: "refused" };
    }
    let workers;
    try {
      workers = loginWorkers(this.env.LOGIN_WORKERS);
    } catch (error) {
      log("login not answered", { operation, error });
      return { status: "unavailable" };
    }
    try {
      const id = await this.#caller(token, "worker-login-v1", [...workers.values()]);
      if (!id) return { status: "refused" };
      const listed = [...workers.keys()];
      const alias = listed.find((name) => workers.get(name) === id);
      const run = () => this.#login(answer, request, { alias, listed });
      return await timed("login", { operation, worker: alias }, run, outcomeOf);
    } catch {
      return { status: "unavailable" };
    }
  }
  async #login(...asked) {
    if (await this.#account.lost()) return { status: "disconnected" };
    try {
      return await readLogin({ account: this.#account, openSnapshot }, ...asked);
    } catch (error) {
      if (await this.#account.lost()) return { status: "disconnected" };
      throw error;
    }
  }

  async alarm() {
    await timed("alarm", {}, async () => {
      await this.#settling.run();
      await this.#alarm.run();
    });
  }
}

// For Lustret, whose browsers run managed Pateat. It holds the operations of
// host.mjs and authenticates each launch itself.
export class Browser extends WorkerEntrypoint {
  open(token) {
    const call =
      (operation) =>
      (...args) =>
        vaultOf(this.ctx).browser(token, operation, ...args);
    return grant({ session: call("session"), request: call("request"), end: call("end") });
  }
}

// For Workers that sign in to the owner's own accounts. Each call names the sign-in
// page. Who calls is known from the token alone.
export class WorkerLogin extends WorkerEntrypoint {
  login(token, input) {
    return this.#ask("login", token, input);
  }
  assertion(token, input, options) {
    return this.#ask("assertion", token, input, options);
  }
  async #ask(method, ...args) {
    try {
      return await vaultOf(this.ctx)[method](...args);
    } catch (error) {
      log("login not answered", { operation: method, error });
      return { status: "unavailable" };
    }
  }
}

const app = createApp((c) => vaultOf(c.executionCtx));
export default {
  fetch: (request, env, ctx) => app.fetch(request, env, ctx),
};
