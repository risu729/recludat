// Only imported by the trusted owner page. Each attempt gets
// a fresh dedicated Worker. No runtime messaging or page RPC is installed.
import { check, exact } from "../workers/wire.mjs";

export async function enrollProvider(input, options = {}) {
  const controller = new AbortController();
  let worker;
  let timer;
  let signal;
  let abort;
  try {
    const { challenge, relay, vaultwardenOrigin } = options;
    const hosted = relay !== undefined;
    if (hosted) {
      check(typeof relay === "function" && vaultwardenOrigin === undefined);
      check(location.protocol === "https:" && ["cloud-us", "cloud-eu"].includes(input.server));
    }
    check(
      typeof Window === "function" &&
        globalThis instanceof Window &&
        globalThis.isSecureContext &&
        window.top === window &&
        (location.protocol === "chrome-extension:" ||
          (location.protocol === "https:" &&
            (hosted || location.origin === vaultwardenOrigin) &&
            !navigator.serviceWorker?.controller)),
    );
    signal = options.signal;
    check(signal === undefined || (signal instanceof AbortSignal && !signal.aborted));
    worker = new Worker(new URL("./provider-worker.mjs", import.meta.url), { type: "module" });
    return await new Promise((resolve, reject) => {
      abort = () => reject(new Error("unavailable"));
      signal?.addEventListener("abort", abort, { once: true });
      timer = setTimeout(abort, 180_000);
      worker.onerror = (event) => {
        event.preventDefault();
        abort();
      };
      worker.onmessageerror = abort;
      let waiting = false;
      worker.onmessage = async (event) => {
        try {
          check(
            event.origin === "" &&
              event.source === null &&
              event.isTrusted &&
              event.currentTarget === worker &&
              event.ports.length === 0 &&
              !waiting,
          );
          const result = event.data;
          if (
            result.kind === "relay" ||
            result.kind === "mfa-required" ||
            result.kind === "new-device-verification-required"
          ) {
            waiting = true;
            const answer =
              result.kind === "relay"
                ? await relay(result.request, controller.signal)
                : await challenge(result);
            if (worker && !signal?.aborted) worker.postMessage(answer);
            waiting = false;
            return;
          }
          exact(result, ["enrollment", "prepared", "session"]);
          resolve(result);
        } catch {
          abort();
        }
      };
      // The trusted host supplies the pin separately from all form data.
      worker.postMessage({ input, vaultwardenOrigin, hosted });
    });
  } catch {
    throw new Error("unavailable");
  } finally {
    controller.abort();
    clearTimeout(timer);
    if (abort) signal?.removeEventListener("abort", abort);
    worker?.terminate();
    worker = undefined;
  }
}
