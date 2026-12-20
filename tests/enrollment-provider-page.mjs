// Only loaded in the synthetic owner page. No operational UI or RPC.
import { enrollProvider } from "./provider.mjs";

const module = await WebAssembly.compile(
  await (await fetch(new URL("./provider.wasm", import.meta.url))).arrayBuffer(),
);

async function relay(request, signal) {
  const response = await fetch("/relay", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(request),
    redirect: "error",
    cache: "no-store",
    referrerPolicy: "no-referrer",
    signal,
  });
  if (!response.ok) throw new Error("unavailable");
  return response.json();
}

globalThis.providerProbe = async (input, answers, cancel, vaultwardenOrigin, host) => {
  const challenges = [];
  const controller = new AbortController();
  if (cancel === "before") controller.abort();
  try {
    const result = await enrollProvider(
      { ...input, module },
      {
        vaultwardenOrigin,
        ...(host ? { relay } : {}),
        signal: controller.signal,
        challenge(prompt) {
          challenges.push(prompt);
          if (cancel === "challenge") controller.abort();
          return answers.shift();
        },
      },
    );
    return { result, challenges };
  } catch (error) {
    return { rejected: error.message === "unavailable", challenges };
  }
};
