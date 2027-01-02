// The account of one session: the access-token read, the refresh grant and the fixed changes at
// the end of this file. Its fetch runs in workerd. Do not import the extension's
// password transport here, only the exchange that both share.
import { bitwardenEndpoints } from "../packages/provider/src/environment.ts";
import {
  cipherDto,
  folderDto,
  list,
  read,
  record,
  tokenClaims,
} from "../packages/provider/src/account-response.ts";
import { exchange, ExchangeError } from "../packages/provider/src/http.ts";
import { check, concealed, exact, step, unavailable } from "../workers/wire.mjs";
import { protocolHeaders, PROVIDER_RESPONSE_LIMIT } from "./provider-protocol.mjs";
import { admitProviderSession, prepareAccount, sessionTokens } from "./provider-session.mjs";

export { admitProviderSession };

const json = (limit) => (response, body) => {
  check(response.status === 200, "status " + response.status);
  return body(limit);
};

const endings = { cancelled: "aborted", timeout: "no answer in time", redirect: "redirected" };
async function request(url, init, { fetch, signal, clientId }, read) {
  const headers = { Accept: "application/json", ...protocolHeaders(clientId), ...init.headers };
  const options = { fetch, signal, timeoutMs: 15_000, redirect: "manual" };
  try {
    return await exchange(url, { ...init, headers }, options, read);
  } catch (error) {
    throw error instanceof ExchangeError ? unavailable(endings[error.code] ?? error.code) : error;
  }
}

function authentication(session) {
  const { accessToken, expiresAt, kdf } = session;
  const expiresIn = Math.ceil((expiresAt - Date.now()) / 1000);
  check(expiresIn > 0);
  return {
    kind: "authenticated",
    tokens: { accessToken, tokenType: "Bearer", expiresIn },
    encryptedAccount: kdf.pBKDF2
      ? { Kdf: 0, KdfIterations: kdf.pBKDF2.iterations }
      : {
          Kdf: 1,
          KdfIterations: kdf.argon2id.iterations,
          KdfMemory: kdf.argon2id.memory,
          KdfParallelism: kdf.argon2id.parallelism,
        },
  };
}

// The host serializes a refresh for one durable session. Before another
// provider request it must commit the replacement and acknowledge it. No
// automatic replay on transport, authentication, or persistence failure.
export async function refreshProvider(input, options = {}) {
  try {
    const { signal, fetch = globalThis.fetch.bind(globalThis), onRotate } = options;
    check(signal === undefined || signal instanceof AbortSignal);
    let session = admitProviderSession(input);
    const clientId = tokenClaims(session.accessToken, 0).client_id;
    const transport = { fetch, signal, clientId };
    const { identityUrl, apiUrl } = bitwardenEndpoints(session.profile);
    if (session.expiresAt <= Date.now() + 60_000) {
      check(typeof onRotate === "function");
      session = await step("refresh", () => renew(session, identityUrl, transport));
      check((await onRotate(structuredClone(session))) === true);
    }
    check(session.expiresAt > Date.now(), "expired");
    const prepared = await step("sync", async () => {
      const sync = await request(
        apiUrl + "/sync",
        { method: "GET", headers: { Authorization: "Bearer " + session.accessToken } },
        transport,
        json(PROVIDER_RESPONSE_LIMIT),
      );
      check(!signal?.aborted, "aborted");
      return prepareAccount(session, authentication(session), sync);
    });
    return { prepared, session };
  } catch (error) {
    throw concealed(error);
  }
}

async function renew(session, identityUrl, transport) {
  const { clientId } = transport;
  const reply = await request(
    identityUrl + "/connect/token",
    {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded; charset=utf-8" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        client_id: clientId,
        refresh_token: session.refreshToken,
      }).toString(),
    },
    transport,
    json(256 * 1024),
  );
  // Keep auth-models' password and challenge schemas out of this module.
  check(reply.error === undefined && reply.token_type.toLowerCase() === "bearer");
  check(reply.expires_in <= 2_147_483_647);
  const renewed = {
    tokenType: "Bearer",
    accessToken: reply.access_token,
    refreshToken: reply.refresh_token,
    expiresIn: reply.expires_in,
  };
  return admitProviderSession({
    ...session,
    ...sessionTokens(renewed, { ...session, clientId }, Date.now()),
  });
}

const itemId = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/u;
const states = { archive: "archive", unarchive: "unarchive", trash: "delete", restore: "restore" };
const newKeys = "type folderId favorite reprompt key name notes data encryptedByKeyId";
// Each kind of new item, with its type and the property of its content.
const created = {
  "create-login": { 1: "login" },
  "create-note": { 2: "secureNote" },
  "create-item": {
    3: "card",
    4: "identity",
    5: "sshKey",
    6: "bankAccount",
    7: "driversLicense",
    8: "passport",
  },
};
const updateKeys =
  newKeys +
  " login card identity secureNote sshKey bankAccount driversLicense passport" +
  " fields passwordHistory attachments2 lastKnownRevisionDate archivedDate";

function closed(body, keys) {
  const known = keys.split(" ");
  check(body && typeof body === "object" && !Array.isArray(body));
  check(Object.keys(body).every((key) => known.includes(key)));
}

// The complete list of requests that can change the provider's data. A
// permanent deletion of an item has no entry here. It would use POST or DELETE
// on the path that moves an item to the trash with PUT.
function route(change, userId) {
  const { op, id } = change;
  if (Object.hasOwn(created, op)) {
    exact(change, ["op", "body"]);
    const { type } = change.body;
    check(typeof type === "number" && Object.hasOwn(created[op], type));
    closed(change.body, newKeys + " " + created[op][type]);
    return ["POST", "/ciphers", { ...change.body, encryptedFor: userId }];
  }
  if (op === "create-folder") {
    exact(change, ["op", "body"]);
    exact(change.body, ["name"]);
    return ["POST", "/folders", change.body];
  }
  check(typeof id === "string" && itemId.test(id));
  check(typeof change.base === "string" && /^[0-9a-f]{64}$/u.test(change.base));
  if (op === "update") {
    exact(change, ["op", "id", "base", "body"]);
    closed(change.body, updateKeys);
    return ["PUT", "/ciphers/" + id, { ...change.body, encryptedFor: userId }];
  }
  if (op === "move") {
    exact(change, ["op", "id", "base", "folderId"]);
    check(change.folderId === null || itemId.test(change.folderId));
    return ["PUT", "/ciphers/move", { ids: [id], folderId: change.folderId }];
  }
  if (op === "rename-folder") {
    exact(change, ["op", "id", "base", "body"]);
    exact(change.body, ["name"]);
    return ["PUT", "/folders/" + id, change.body];
  }
  if (op === "favorite") {
    // The provider sets both values, also the one that shall stay.
    exact(change, ["op", "id", "base", "favorite", "folderId"]);
    const { favorite, folderId } = change;
    check(typeof favorite === "boolean" && (folderId === null || itemId.test(folderId)));
    return ["PUT", "/ciphers/" + id + "/partial", { folderId, favorite }];
  }
  exact(change, ["op", "id", "base"]);
  if (op === "delete-folder") return ["DELETE", "/folders/" + id];
  check(Object.hasOwn(states, op));
  return ["PUT", "/ciphers/" + id + "/" + states[op]];
}

// Look for the folder's items in the provider's complete answer, also for those
// of an unsupported type or in the trash. Any other change of the folders can
// be a new name below this one, which only the WASM module can read.
function checkEmpty(raw, { id, base }, { foldersOf }) {
  const sync = record(raw);
  const folders = list(read(sync, "folders")).map((folder) => folderDto(record(folder)));
  if (foldersOf(folders) !== base) return "changed";
  const occupied = list(read(sync, "ciphers")).some((item) => {
    const folderId = read(record(item), "folderId");
    return typeof folderId === "string" && folderId.toLowerCase() === id;
  });
  return occupied ? "occupied" : null;
}

// The provider accepts new items of these types even while it leaves them out
// of every sync, so nobody could see them. It says so in its configuration.
const flagged = [6, 7, 8];
function offered(raw) {
  const flags = read(record(raw), "featureStates");
  return flags != null && record(flags)["pm-32009-new-item-types"] === true;
}

// Send one change with a session that a read has just used. "refused",
// "changed", "incomplete", "occupied" and "unoffered" mean that nothing was sent.
// "accepted" and "rejected" are the provider's clear answers, and "unknown" is
// every other end. Never sends twice. `keep` stores the encrypted item or
// folder as it is right before the change. If it fails, nothing is sent. `report`
// gets the status of a rejected change, or the error that ended this one.
// `compare` is workers/cipher.mjs. Its WASM module could also unlock an account,
// so this module does not import it.
export async function sendChange(input, change, options = {}) {
  let sent = false;
  try {
    const { signal, fetch = globalThis.fetch.bind(globalThis), keep, report, compare } = options;
    const session = admitProviderSession(input);
    check(session.expiresAt > Date.now());
    const transport = { fetch, signal, clientId: tokenClaims(session.accessToken, 0).client_id };
    const { apiUrl } = bitwardenEndpoints(session.profile);
    const headers = { Authorization: "Bearer " + session.accessToken };
    const [method, path, body] = route(change, session.userId);
    const payload = body && JSON.stringify(body);
    const folder = change.op === "rename-folder";
    check(folder ? keep : !keep || change.op === "update");
    check(!payload || payload.length <= 1024 * 1024);
    if (change.op === "delete-folder") {
      // The provider would delete a folder with items too, and they would lose
      // their folder. It offers no conditional request.
      const raw = await request(
        apiUrl + "/sync",
        { method: "GET", headers },
        transport,
        json(PROVIDER_RESPONSE_LIMIT),
      );
      const problem = checkEmpty(raw, change, compare);
      if (problem) return problem;
    } else if (change.op === "create-item" && flagged.includes(body.type)) {
      const raw = await request(
        apiUrl + "/config",
        { method: "GET", headers },
        transport,
        json(1024 * 1024),
      );
      if (!offered(raw)) return "unoffered";
    } else if (change.id !== undefined) {
      // The provider compares revision dates with a tolerance, and moving or
      // archiving leaves them unchanged. Compare the whole item right before
      // changing it. Only the provider itself could close the remaining gap.
      const raw = await request(
        apiUrl + (folder ? "/folders/" : "/ciphers/") + change.id,
        { method: "GET", headers },
        transport,
        json(4 * 1024 * 1024),
      );
      check(typeof raw.id === "string" && raw.id.toLowerCase() === change.id);
      const item = folder ? folderDto(raw) : cipherDto(raw, raw.type, change.id);
      if (compare.contentOf(item) !== change.base) return "changed";
      if (change.op === "favorite") check((item.folderId ?? null) === change.folderId);
      if (change.op === "update" && !compare.complete(raw, item)) return "incomplete";
      await keep?.(session.userId, item);
    }
    check(session.expiresAt > Date.now());
    return await request(
      apiUrl + path,
      {
        method,
        headers: payload ? { ...headers, "Content-Type": "application/json" } : headers,
        ...(payload ? { body: payload } : {}),
      },
      {
        ...transport,
        fetch: (...args) => {
          sent = true;
          return fetch(...args);
        },
      },
      ({ status }) => {
        if (status >= 200 && status < 300) return "accepted";
        check(status >= 400 && status < 500 && status !== 408, "status " + status);
        report?.({ status });
        return "rejected";
      },
    );
  } catch (error) {
    options.report?.({ sent, error });
    return sent ? "unknown" : "refused";
  }
}
