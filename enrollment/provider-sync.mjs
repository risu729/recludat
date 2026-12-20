// Sync has only the access-token read and refresh grants. Its fetch runs
// in workerd, where redirect: "manual" lets us reject every redirect before
// following it. Do not import the extension's password transport here.
import { bitwardenEndpoints } from "pateat/packages/bitwarden/src/environment";
import { tokenClaims } from "pateat/packages/bitwarden/src/account-response";
import { check } from "../workers/wire.mjs";
import { protocolHeaders, PROVIDER_RESPONSE_LIMIT } from "./provider-protocol.mjs";
import { admitProviderSession, prepareAccount, sessionTokens } from "./provider-session.mjs";

export { admitProviderSession };

async function readJson(response, url, limit) {
  check(response.status === 200 && !response.redirected && (!response.url || response.url === url));
  const type = response.headers.get("Content-Type")?.split(";")[0]?.trim();
  check(/^application\/(?:json|[a-z0-9!#$&^_.+-]+\+json)$/iu.test(type));
  const size = response.headers.get("Content-Length");
  check(size === null || (/^\d+$/u.test(size) && Number(size) <= limit));
  const decoder = new TextDecoder("utf-8", { fatal: true });
  const reader = response.body.getReader();
  let length = 0;
  let text = "";
  try {
    for (;;) {
      const chunk = await reader.read();
      if (chunk.done) break;
      check(chunk.value instanceof Uint8Array && chunk.value.length > 0);
      length += chunk.value.byteLength;
      check(length <= limit);
      text += decoder.decode(chunk.value, { stream: true });
    }
    return JSON.parse(text + decoder.decode());
  } finally {
    reader.releaseLock();
  }
}

async function request(url, init, limit, { fetch, signal, clientId }) {
  check(!signal?.aborted);
  const controller = new AbortController();
  const { promise, reject } = Promise.withResolvers();
  const stop = () => {
    controller.abort();
    reject(new Error("unavailable"));
  };
  const timer = setTimeout(stop, 15_000);
  signal?.addEventListener("abort", stop, { once: true });
  try {
    const pending = fetch(url, {
      ...init,
      headers: {
        Accept: "application/json",
        ...protocolHeaders(clientId),
        ...init.headers,
      },
      signal: controller.signal,
      credentials: "omit",
      cache: "no-store",
      referrerPolicy: "no-referrer",
      redirect: "manual",
    }).then(async (response) => {
      try {
        check(!controller.signal.aborted);
        return await readJson(response, url, limit);
      } finally {
        void response.body?.cancel().catch(() => {});
      }
    });
    return await Promise.race([pending, promise]);
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener("abort", stop);
    controller.abort();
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
    const {
      signal,
      fetch = globalThis.fetch.bind(globalThis),
      onRotate,
      vaultwardenOrigin,
    } = options;
    check(signal === undefined || signal instanceof AbortSignal);
    let session = admitProviderSession(input, { vaultwardenOrigin });
    const clientId = tokenClaims(session.accessToken, 0).client_id;
    const transport = { fetch, signal, clientId };
    const { identityUrl, apiUrl } = bitwardenEndpoints(session.profile);
    if (session.expiresAt <= Date.now() + 60_000) {
      check(typeof onRotate === "function");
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
        256 * 1024,
        transport,
      );
      // Keep auth-models' password and challenge schemas out of Sync.
      check(reply.error === undefined && reply.token_type.toLowerCase() === "bearer");
      check(reply.expires_in <= 2_147_483_647);
      const renewed = {
        tokenType: "Bearer",
        accessToken: reply.access_token,
        refreshToken: reply.refresh_token,
        expiresIn: reply.expires_in,
      };
      session = admitProviderSession(
        {
          ...session,
          ...sessionTokens(renewed, { ...session, clientId }, Date.now()),
        },
        { vaultwardenOrigin },
      );
      check((await onRotate(structuredClone(session))) === true);
    }
    check(session.expiresAt > Date.now());
    const sync = await request(
      apiUrl + "/sync",
      { method: "GET", headers: { Authorization: "Bearer " + session.accessToken } },
      PROVIDER_RESPONSE_LIMIT,
      transport,
    );
    check(!signal?.aborted);
    return { prepared: prepareAccount(session, authentication(session), sync), session };
  } catch {
    throw new Error("unavailable");
  }
}
