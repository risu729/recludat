import { DurableObject, WorkerEntrypoint } from "cloudflare:workers";
import { calledBy, forward, grant } from "../caller.mjs";
import { opened } from "../open.mjs";
import { authorized, ownerEntry } from "../owner.mjs";
import { expireKept } from "../retention.mjs";
import { AccountStore } from "../state.mjs";
import { activate, readAccount } from "./account.mjs";
import { changeAccount } from "./changes.mjs";
import { createHost, createTurns, hostOperations } from "./host.mjs";
import { readHistory, readItem } from "./history.mjs";
import { Journal } from "./journal.mjs";
import { initSync, openSnapshot, prepareChange } from "../../packages/provider/src/vault.ts";
import module from "../../.build/bw_client_bg.wasm";
import { known, log, outcomeOf, reported, timed } from "../log.mjs";
import { operations as changeOperations } from "../values.mjs";
import { check, identifier } from "../wire.mjs";
import { collect, disconnected, loginRequest, readLogin, sign, signRequest } from "./login.mjs";
import { manage } from "./management.mjs";
import { Notes } from "./notes.mjs";
import { publish, exchange } from "./operations.mjs";
import { readReceipts, Receipts } from "./receipts.mjs";

initSync({ module });
const readOperations = ["changes", "folders", "history", "item", "search"];
// Near Lustret's browsers and Sync. The hint counts only when an object is first
// used, so a move takes a new name, and the owner has to enroll again.
const place = "apac-ne";
const stateOf = (exports) => exports.VaultState.getByName(place, { locationHint: place });
// Passes the token of a caller on to the object, which checks it.
const primary = ({ exports }, scope, token, names) =>
  forward(stateOf(exports).open(scope, token), names);

export class VaultState extends DurableObject {
  #store;
  #journal;
  #notes;
  #receipts;
  #turns = createTurns();
  #host;
  constructor(ctx, env) {
    super(ctx, env);
    this.#store = new AccountStore(ctx.storage, "vault", env.PROTECTION_KEY);
    this.#journal = new Journal(ctx.storage, env.PROTECTION_KEY);
    this.#notes = new Notes(env.PROTECTION_KEY);
    this.#receipts = new Receipts(ctx.storage, env.PROTECTION_KEY);
    // A scan of a browser spans several calls, so each read opens Sync by itself.
    const source = Object.fromEntries(
      ["pull", "confirm"].map((name) => [
        name,
        (...args) => this.#source((operations) => operations[name](...args)),
      ]),
    );
    this.#host = createHost({ store: this.#store, source, openSnapshot }, this.#turns);
  }
  // Returns the operations of one scope to the Worker that it is for. The scope
  // names the audience of its token.
  async open(scope, token) {
    const operations = {
      "read-v1": {
        read: (request) => this.#read(request),
      },
      "write-v1": { change: (request) => this.#change(request) },
      "enroll-v1": reported("enrollment", {
        status: () => this.#store.ownerStatus(),
        begin: (expected, ticket) => this.#begin(expected, ticket),
        stage: (id, payload) => this.#stage(id, payload),
        revoke: (id) => this.#revoke(id),
        // Change records outlive a revoke, so the owner needs a way to delete them.
        receiptCount: () => this.#receipts.count(),
        clearReceipts: () => this.#clearReceipts(),
      }),
      "browser-v1": {
        session: () => this.#browser("session", () => this.#host.session()),
        request: (session, body) =>
          this.#browser(known(body?.op, hostOperations), () => this.#host.request(session, body)),
        end: (launchId) => this.#host.end(launchId),
      },
    };
    check(Object.hasOwn(operations, scope));
    const { ACCOUNT_ID: account, MCP_WORKER_ID, LUSTRET_WORKER_ID } = this.env;
    const worker = scope === "browser-v1" ? LUSTRET_WORKER_ID : MCP_WORKER_ID;
    const audience = "recludat-vault/" + scope;
    check(await calledBy(token, { account, workers: [worker], audience }));
    return grant(operations[scope]);
  }
  async #browser(operation, run) {
    return await timed("browser", { operation }, run).catch(() => null);
  }
  // What the owner released to a Worker outside Recludat, or a reason. The caller
  // gets a plain value in one call, so nothing stays open for it.
  login(token, input) {
    return this.#released("login", token, collect, loginRequest(input));
  }
  assertion(token, input, options) {
    return this.#released("assertion", token, sign, signRequest(input, options));
  }
  async #released(operation, token, answer, request) {
    const { ACCOUNT_ID: account, KOGANE_WORKER_IDS: ids } = this.env;
    const audience = "recludat-vault/kogane-login-v1";
    if (!request) {
      log("login request not valid", { operation });
      return { status: "refused" };
    }
    try {
      const worker = await calledBy(token, { account, workers: ids.split(","), audience });
      if (!worker) return { status: "refused" };
      return await timed(
        "login",
        { operation, worker },
        () => this.#turns(() => this.#login(answer, request, worker)),
        outcomeOf,
      );
    } catch {
      return { status: "unavailable" };
    }
  }
  async #login(...asked) {
    if ((await this.#store.ownerStatus()).phase !== "active") return { status: "disconnected" };
    return await this.#source(async (source) => {
      try {
        return await readLogin({ store: this.#store, source, openSnapshot }, ...asked);
      } catch (error) {
        if (await disconnected(this.#store, source)) return { status: "disconnected" };
        throw error;
      }
    });
  }
  async #source(use) {
    return await opened(this.env.PROVIDER, this.env.SOURCE_TOKEN, use);
  }
  async alarm() {
    await timed("alarm", {}, async () => {
      await this.#store.expire(this.ctx.storage);
      await expireKept(this.#receipts, this.ctx.storage);
    });
  }
  #clearReceipts() {
    this.#receipts.clear();
    return this.#receipts.count() === 0;
  }
  async #begin(expected, ticket) {
    const key = await this.#store.begin(expected, ticket);
    await this.ctx.storage.setAlarm(ticket.expiresAt);
    return key;
  }
  #revoke(id) {
    const revoked = this.#store.revoke(id);
    if (revoked) this.#journal.clear();
    return revoked;
  }
  async #stage(id, payload) {
    try {
      return await this.#source((source) =>
        activate(this.#store, source, openSnapshot, id, payload),
      );
    } catch (error) {
      log("connection not activated", { error });
      return false;
    }
  }
  async #read(request) {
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
    const withVersions = { history: readHistory, item: readItem }[request.op];
    const read = (source) =>
      withVersions
        ? withVersions({ store: this.#store, notes: this.#notes, source, openSnapshot }, request)
        : readAccount(this.#store, source, openSnapshot, request);
    return await this.#turns(() => this.#source(read));
  }
  async #change(request) {
    const deps = {
      store: this.#store,
      journal: this.#journal,
      notes: this.#notes,
      receipts: this.#receipts,
      openSnapshot,
      prepareChange,
      scheduleExpiry: () => expireKept(this.#receipts, this.ctx.storage),
    };
    const run = (source) => changeAccount({ ...deps, source }, request);
    const send = () =>
      this.#turns(() =>
        this.#source(run).catch((error) => {
          // Without a token nothing is sent. The journal still knows an earlier call.
          log("change not started", { error });
          return run({});
        }),
      );
    try {
      const operation = known(request?.op, changeOperations);
      return await timed("change", { operation }, send, outcomeOf);
    } catch {
      return null;
    }
  }
}
export class Enrollment extends ownerEntry(stateOf) {}

export class SyncIngress extends WorkerEntrypoint {
  async begin(connectionId) {
    try {
      identifier(connectionId);
      return (await this.env.CONTROL.begin(connectionId)) === true;
    } catch (error) {
      log("refresh not started", { error });
      return false;
    }
  }
  async publish(connectionId, stamp, ciphertext) {
    try {
      return await publish(this.env.CONTROL, openSnapshot, connectionId, stamp, ciphertext);
    } catch (error) {
      log("refresh not stored", { error });
      return false;
    }
  }
}

// The isolated comparison harness only. Production supplies no CONTROL.
export class Pateat extends WorkerEntrypoint {
  async exchange(raw, assertion) {
    try {
      return await exchange(this.env.CONTROL, openSnapshot, raw, assertion);
    } catch {
      return null;
    }
  }
}
// Scope the management interface to a configured consumer. Binding properties
// are deployment controls. The MCP Worker authenticates the owner and applies
// the tool policy. Request arguments never select a connection or an interface.
export class Management extends WorkerEntrypoint {
  async open(token) {
    authorized(this.ctx.props, "recludat-mcp", "read-v1");
    // Only the local acceptance harness supplies CONTROL. No failed live
    // request ever switches to another data set.
    if (this.env.CONTROL && !this.env.PROTECTION_KEY)
      return grant({ read: (request) => this.#harness(request) });
    return primary(this.ctx, "read-v1", token, ["read"]);
  }
  async #harness(request) {
    try {
      const connection = this.env.MANAGEMENT_CONNECTION;
      const reply = await manage(this.env.CONTROL, openSnapshot, connection, request);
      // The harness has no Sync, so no change and no version either.
      const history = { versions: [], more: false };
      return request.op === "item" ? { ...reply, history } : reply;
    } catch {
      return null;
    }
  }
}

// The only way to change the vault. It has its own binding and audience, so that
// a reader can never write. A request names one typed operation. It cannot name
// a route, ciphertext or an account.
export class Changes extends WorkerEntrypoint {
  async open(token) {
    authorized(this.ctx.props, "recludat-mcp", "write-v1");
    return primary(this.ctx, "write-v1", token, ["change"]);
  }
}

// For Lustret, whose browsers run managed Pateat. It holds the operations of
// host.mjs and authenticates each launch itself.
export class Browser extends WorkerEntrypoint {
  async open(token) {
    authorized(this.ctx.props, "lustret-runtime", "browser-v1");
    return primary(this.ctx, "browser-v1", token, ["session", "request", "end"]);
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
