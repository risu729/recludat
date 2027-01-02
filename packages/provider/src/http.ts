import type { BitwardenErrorCode } from "./errors.js";

/** Why an exchange with the provider ended. It carries no text of the caller, server or runtime. */
export class ExchangeError extends Error {
  readonly code: BitwardenErrorCode;
  readonly status: number | undefined;
  constructor(code: BitwardenErrorCode, status?: number) {
    super(code);
    this.name = "ExchangeError";
    this.code = code;
    this.status = status;
  }
}

export type ExchangeOptions = {
  fetch: (url: string, init: RequestInit) => Promise<Response>;
  signal?: AbortSignal | undefined;
  /** For the whole exchange, with the body. */
  timeoutMs: number;
  /**
   * The exchange refuses every redirect in both modes. workerd has "error" only from the
   * compatibility date 2026-12-22 on.
   */
  redirect: "error" | "manual";
};

/**
 * One request to the provider, without a retry. `read` checks the status and can read the body as
 * JSON of at most `limit` bytes. An error of `fetch` or `read` itself passes through unchanged.
 */
export async function exchange<T>(
  url: string,
  init: RequestInit,
  { fetch, signal, timeoutMs, redirect }: ExchangeOptions,
  read: (response: Response, json: (limit: number) => Promise<unknown>) => T | Promise<T>,
): Promise<T> {
  if (signal?.aborted) throw new ExchangeError("cancelled");
  const controller = new AbortController();
  let stop: ExchangeError | undefined;
  const { promise: stopped, reject } = Promise.withResolvers<never>();
  function end(code: "cancelled" | "timeout") {
    if (stop) return;
    stop = new ExchangeError(code);
    // Caller reasons may contain secrets; never propagate them to fetch or errors.
    controller.abort();
    reject(stop);
  }
  const cancel = () => end("cancelled");
  signal?.addEventListener("abort", cancel, { once: true });
  const timer = setTimeout(() => end("timeout"), timeoutMs);
  let body: ReadableStream<Uint8Array> | null = null;
  try {
    const pending = fetch(url, {
      ...init,
      signal: controller.signal,
      redirect,
      credentials: "omit",
      cache: "no-store",
      referrerPolicy: "no-referrer",
    });
    // Even a non-cooperative injected fetch must not leave a late body open.
    void pending.then(
      (response) => {
        if (controller.signal.aborted) void response.body?.cancel().catch(() => {});
        return undefined;
      },
      () => undefined,
    );
    const response = await Promise.race([pending, stopped]);
    body = response.body;
    if (
      response.redirected ||
      response.type === "opaqueredirect" ||
      (response.status >= 300 && response.status < 400) ||
      (response.url && response.url !== url)
    )
      throw new ExchangeError("redirect");
    return await read(response, (limit) => readJson(response, limit, stopped));
  } catch (error) {
    throw error instanceof ExchangeError ? error : (stop ?? error);
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener("abort", cancel);
    // The reader of a complete or refused body has let it go by now.
    void body?.cancel().catch(() => {});
    // Stop the browser fetch/body after any rejection, including header/schema failures.
    controller.abort();
  }
}

async function readJson(
  response: Response,
  limit: number,
  stopped: Promise<never>,
): Promise<unknown> {
  const contentType = response.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase();
  if (!contentType || !/^application\/(?:json|[a-z0-9!#$&^_.+-]+\+json)$/.test(contentType))
    throw new ExchangeError("invalid-response");
  const length = response.headers.get("content-length");
  if (length !== null) {
    if (!/^\d+$/.test(length) || !Number.isSafeInteger(Number(length)))
      throw new ExchangeError("invalid-response");
    if (Number(length) > limit) throw new ExchangeError("response-too-large");
  }
  if (!response.body) throw new ExchangeError("invalid-response");
  const reader: ReadableStreamDefaultReader<Uint8Array> = response.body.getReader();
  try {
    const decoder = new TextDecoder("utf-8", { fatal: true });
    const parts: string[] = [];
    let part = "";
    let bytes = 0;
    let chunks = 0;
    // Sequential reads enforce the byte budget before decoding or JSON allocation.
    for (let chunk = await Promise.race([reader.read(), stopped]); !chunk.done;) {
      if (!(chunk.value instanceof Uint8Array)) throw new ExchangeError("invalid-response");
      bytes += chunk.value.byteLength;
      if (bytes > limit) throw new ExchangeError("response-too-large");
      try {
        part += decoder.decode(chunk.value, { stream: true });
      } catch {
        throw new ExchangeError("invalid-response");
      }
      // Tiny chunks must not allocate one retained string-array entry per byte.
      if (part.length >= 65536) {
        parts.push(part);
        part = "";
      }
      chunks += 1;
      if (chunks % 256 === 0) {
        // Yield a task so an immediately readable stream cannot starve abort/timeout.
        await Promise.race([new Promise<void>((resolve) => setTimeout(resolve, 0)), stopped]);
      }
      chunk = await Promise.race([reader.read(), stopped]);
    }
    try {
      parts.push(part + decoder.decode());
      return JSON.parse(parts.join(""));
    } catch {
      throw new ExchangeError("invalid-response");
    }
  } finally {
    // A cancel after the end does nothing.
    void reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}
