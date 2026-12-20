import { bitwardenEndpoints } from "pateat/packages/bitwarden/src/environment";
import { check } from "../workers/wire.mjs";

export const PROVIDER_REQUEST_LIMIT = 24 * 1024;
export const PROVIDER_RESPONSE_LIMIT = 16 * 1024 * 1024;

export function checkSize(value, limit) {
  const raw = JSON.stringify(value);
  check(raw.length <= limit && new TextEncoder().encode(raw).byteLength <= limit);
}

// Non-desktop V2 read compatibility, Bitwarden server 416c90ae
// src/Core/KeyManagement/Constants.cs. This is a protocol capability,
// independent of the app version. Recludat rejects unsupported ciphers.
export function protocolHeaders(clientId) {
  check(clientId === "web" || clientId === "browser");
  return {
    "Bitwarden-Client-Version": "2026.10.1",
    "Device-Type": clientId === "web" ? "9" : "2",
  };
}

// Adapt Pateat's fixed extension transport to the actual enrollment host.
// Browser type 9 is Chrome, type 2 is its extension. A web page never
// announces itself as the extension. workerd rejects redirects manually.
export function enrollmentFetch(profile, clientId, fetch, relay = false) {
  const { apiUrl, identityUrl } = bitwardenEndpoints(profile);
  const properties = protocolHeaders(clientId);
  return (url, init) => {
    const grant = url === identityUrl + "/connect/token";
    check(
      (init.method === "GET" && url === apiUrl + "/sync") ||
        (init.method === "POST" &&
          (grant ||
            url === identityUrl + "/accounts/prelogin/password" ||
            url === apiUrl + "/two-factor/send-email-login")),
    );
    let { body } = init;
    if (grant) {
      const form = new URLSearchParams(body);
      check(form.get("grant_type") === "password");
      form.set("client_id", clientId);
      form.set("deviceType", properties["Device-Type"]);
      body = form.toString();
    }
    return fetch(url, {
      ...init,
      headers: { ...init.headers, ...properties },
      body,
      ...(relay ? { redirect: "manual" } : clientId === "web" ? { mode: "same-origin" } : {}),
    });
  };
}
