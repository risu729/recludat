import { DurableObject, WorkerEntrypoint } from "cloudflare:workers";
import { authorized, calledBy, grant } from "../caller.mjs";
import { expireKept } from "../retention.mjs";
import { migrate } from "../schema.mjs";
import { AccountStore } from "../state.mjs";
import { Account } from "./account.mjs";
import { changeAccount } from "./changes.mjs";
import { accountLabelOf, finish, relay } from "./enrollment.mjs";
import { createHost, hostOperations } from "./host.mjs";
import { readHistory, readItem } from "./history.mjs";
import { Journal } from "./journal.mjs";
import { manage } from "./management.mjs";
import { initSync, openSnapshot, prepareChange } from "../../packages/provider/src/vault.ts";
import module from "../../.build/bw_client_bg.wasm";
import { known, log, outcomeOf, reported, timed } from "../log.mjs";
import { operations as changeOperations } from "../values.mjs";
import { check } from "../wire.mjs";
import { collect, loginRequest, readLogin, sign, signRequest } from "./login.mjs";
import { readReceipts, Receipts } from "./receipts.mjs";
import { VersionStore } from "./versions.mjs";

initSync({ module });
const readOperations = ["changes", "folders", "history", "item", "search"];
// Near Lustret's browsers. The hint counts only when an object is first used, so a
// move takes a new name, and the owner has to enroll again.
const place = "apac-ne";
const stateOf = (exports) => exports.VaultState.getByName(place, { locationHint: place });

// Everything that lasts. Each public method takes the token of its caller and checks
// it first. Cloudflare can hand out a stub of this object to other code, so the
// Workers in front of it prove nothing here.
export class VaultState extends DurableObject {
  #store;
  #account;
  #journal;
  #versions;
  #receipts;
  #host;
  #enrollment;
  constructor(ctx, env) {
    super(ctx, env);
    const { storage } = ctx;
    migrate(storage);
    this.#store = new AccountStore(storage, env.PROTECTION_KEY);
    this.#account = new Account(this.#store, { openSnapshot });
    this.#journal = new Journal(storage, env.PROTECTION_KEY);
    this.#versions = new VersionStore(storage, env.PROTECTION_KEY);
    this.#receipts = new Receipts(storage, env.PROTECTION_KEY);
    const deps = { store: this.#store, account: this.#account, openSnapshot };
    this.#host = createHost(deps);
    this.#enrollment = reported("enrollment", this.#ownerOperations(deps));
  }
  // Which of these Workers holds the token, or undefined. The scope names the
  // audience and with it the permission.
  #caller(token, scope, workers) {
    const audience = "recludat-vault/" + scope;
    return calledBy(token, { account: this.env.ACCOUNT_ID, workers, audience });
  }
  async #admit(token, scope, worker) {
    check(await this.#caller(token, scope, [worker]));
  }

  /** One read for a tool, or null if it failed. */
  async read(token, request) {
    await this.#admit(token, "read-v1", this.env.MCP_WORKER_ID);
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
  async change(token, request) {
    await this.#admit(token, "write-v1", this.env.MCP_WORKER_ID);
    const deps = {
      store: this.#store,
      account: this.#account,
      journal: this.#journal,
      versions: this.#versions,
      receipts: this.#receipts,
      prepareChange,
      scheduleExpiry: () => this.#expireKept(),
    };
    try {
      const operation = known(request?.op, changeOperations);
      return await timed("change", { operation }, () => changeAccount(deps, request), outcomeOf);
    } catch {
      return null;
    }
  }

  /** One operation of the owner page. */
  async owner(token, operation, ...args) {
    await this.#admit(token, "enroll-v1", this.env.MCP_WORKER_ID);
    check(Object.hasOwn(this.#enrollment, operation));
    return await this.#enrollment[operation](...args);
  }
  #ownerOperations(deps) {
    const { store, account } = deps;
    const provider = { ...deps, fetch: globalThis.fetch.bind(globalThis) };
    return {
      status: () => store.ownerStatus(),
      // The connected account, for the owner to check.
      account: () => accountLabelOf(store),
      begin: async (expected, ticket) => {
        const key = await store.begin(expected, ticket);
        await this.ctx.storage.setAlarm(ticket.expiresAt);
        return key;
      },
      relay: (id, index, payload) => relay(provider, id, index, payload),
      finish: (id, payload) => finish(provider, id, payload),
      revoke: (id) => {
        const revoked = account.revoke(id);
        if (revoked) this.#journal.clear();
        return revoked;
      },
      // Versions and change records outlive a revoke, so the owner needs a way to
      // delete them.
      saved: () => ({ versions: this.#versions.count(), changes: this.#receipts.count() }),
      clearSaved: () => {
        this.ctx.storage.transactionSync(() => {
          this.#versions.clear();
          this.#receipts.clear();
        });
        return true;
      },
    };
  }

  /** One operation of a browser host. A failure is null. */
  async browser(token, operation, ...args) {
    await this.#admit(token, "browser-v1", this.env.LUSTRET_WORKER_ID);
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
    try {
      const workers = this.env.KOGANE_WORKER_IDS.split(",");
      const worker = await this.#caller(token, "kogane-login-v1", workers);
      if (!worker) return { status: "refused" };
      const run = () => this.#login(answer, request, worker);
      return await timed("login", { operation, worker }, run, outcomeOf);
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
      await this.#store.expire(this.ctx.storage);
      await this.#expireKept();
    });
  }
  async #expireKept() {
    for (const kept of [this.#versions, this.#receipts]) await expireKept(kept, this.ctx.storage);
  }
}

// For the owner page. Its Worker authenticates the owner and passes its own token.
export class Enrollment extends WorkerEntrypoint {
  owner(token, operation, ...args) {
    authorized(this.ctx.props, "recludat-owner", "enroll-v1");
    return stateOf(this.ctx.exports).owner(token, operation, ...args);
  }
}

// For the tools that read. The MCP Worker authenticates the owner and applies the
// policy of the tools. Arguments never select a connection or an interface.
export class Management extends WorkerEntrypoint {
  read(token, request) {
    authorized(this.ctx.props, "recludat-mcp", "read-v1");
    return stateOf(this.ctx.exports).read(token, request);
  }
}

// The only way to change the vault. It has its own binding and audience, so that
// a reader can never write. A request names one typed operation. It cannot name
// a route, ciphertext or an account.
export class Changes extends WorkerEntrypoint {
  change(token, request) {
    authorized(this.ctx.props, "recludat-mcp", "write-v1");
    return stateOf(this.ctx.exports).change(token, request);
  }
}

// For Lustret, whose browsers run managed Pateat. It holds the operations of
// host.mjs and authenticates each launch itself.
export class Browser extends WorkerEntrypoint {
  open(token) {
    authorized(this.ctx.props, "lustret-runtime", "browser-v1");
    const call =
      (operation) =>
      (...args) =>
        stateOf(this.ctx.exports).browser(token, operation, ...args);
    return grant({ session: call("session"), request: call("request"), end: call("end") });
  }
}

// For Workers that sign in to the owner's own accounts, most of them Kogane's. The
// binding names the sign-in page. It does not prove who calls. Only the token
// does.
export class KoganeLogin extends WorkerEntrypoint {
  login(token) {
    return this.#ask("login", token);
  }
  assertion(token, options) {
    return this.#ask("assertion", token, options);
  }
  async #ask(method, token, ...options) {
    try {
      const { consumer, ...input } = this.ctx.props;
      if (consumer !== "kogane") {
        log("login request not valid", { operation: method });
        return { status: "refused" };
      }
      return await stateOf(this.ctx.exports)[method](token, input, ...options);
    } catch (error) {
      log("login not answered", { operation: method, error });
      return { status: "unavailable" };
    }
  }
}

export default {
  fetch() {
    return new Response(null, { status: 404 });
  },
};
