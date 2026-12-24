import {
  deleteHistory,
  registrationState,
  register,
  revoke,
  savedHistory,
} from "../registration.mjs";

const byId = (id) => document.getElementById(id);
const panels = [
  "setup",
  "challenge",
  "cancel",
  "connected",
  "confirmation",
  "saved",
  "clearing",
  "retry",
  "reconnect",
];
const uncertain =
  "Recludat could not confirm the result of this enrollment. Check the current connection before trying again.";
let generation = 0;
let attempt;
let prompt;
let sentEmail = false;
let committing = false;
let named;

function trusted() {
  return (
    window.top === window &&
    globalThis.isSecureContext &&
    location.protocol === "https:" &&
    ["/enroll", "/enroll/"].includes(location.pathname) &&
    !location.search &&
    !location.hash &&
    !navigator.serviceWorker?.controller
  );
}

const hosts = { "cloud-us": "bitwarden.com", "cloud-eu": "bitwarden.eu" };
function hostOf(server) {
  return hosts[server] ?? new URL(server).host;
}

// Returns the server's exact origin or throws the reason to show the owner.
function vaultwarden() {
  const url = URL.parse(byId("address").value.trim());
  if (url?.protocol !== "https:" || /[%*]/u.test(url.hostname))
    throw new Error("Enter the full HTTPS address, such as https://vault.example.com.");
  if (url.username || url.password || url.pathname !== "/" || url.search || url.hash)
    throw new Error("Enter only the server's address, without a path or anything after it.");
  if (/(?:^|\.)bitwarden\.(?:com|eu)\.?$/u.test(url.hostname))
    throw new Error("Choose Bitwarden US or Bitwarden EU from the server list instead.");
  return url.origin;
}
function chosen() {
  const { value } = byId("server");
  return value === "vaultwarden" ? vaultwarden() : value;
}

// Consent covers one server. Every change of the server needs a new one.
function withdraw() {
  byId("consent").checked = false;
  byId("enroll").disabled = true;
}
function choose() {
  withdraw();
  byId("own").hidden = byId("server").value !== "vaultwarden";
  try {
    named = chosen();
  } catch {
    // The owner may still be typing. Enrolling reports the reason.
    named = "";
  }
  byId("destination").textContent = named ? hostOf(named) : "the selected server";
}

function show(title, message, ...visible) {
  byId("password").value = "";
  byId("email").value = "";
  byId("code").value = "";
  withdraw();
  byId("error").hidden = true;
  byId("title").textContent = title;
  byId("status").textContent = message;
  for (const id of panels) {
    byId(id).hidden = !visible.includes(id);
    byId(id).disabled = byId(id).hidden;
  }
  if (generation > 1) byId("title").focus();
}

function problem(message, field) {
  byId("password").value = "";
  byId("code").value = "";
  byId("error").textContent = message;
  byId("error").hidden = false;
  if (field) byId(field).focus();
}

function clearPrompt() {
  prompt?.reject(new Error("Canceled"));
  prompt = undefined;
  byId("code").value = "";
}

function lock() {
  generation++;
  if (!committing) attempt?.abort();
  clearPrompt();
  byId("server").value = "";
  byId("address").value = "";
  choose();
  show("Enrollment unavailable", "Open this page directly in a trusted browser over HTTPS.");
}

function connected(account, message = "") {
  byId("updates").hidden = false;
  const who = account
    ? account.email + " on " + hostOf(account.server) + " is connected."
    : "Recludat has a stored connection but could not read its account.";
  show("Vault connected", (who + " " + message).trim(), "connected");
}

// Shown beside the connection state. Failing to count them must not hide it.
async function showSaved(current) {
  let saved;
  try {
    saved = await savedHistory();
  } catch {
    return;
  }
  const { versions, changes } = saved;
  if (current !== generation || !trusted() || versions + changes === 0) return;
  byId("saved-title").textContent =
    "Saved for up to one year: encrypted earlier versions of items and folders from before Recludat overwrote a value (" +
    versions +
    ") and records of its changes (" +
    changes +
    "). Revoking keeps them for a new enrollment of the same account.";
  byId("saved").hidden = false;
  byId("saved").disabled = false;
}

async function refresh(failure, revoked = false) {
  if (!trusted()) return lock();
  const current = ++generation;
  show("Checking connection…", "Please wait while Recludat checks the stored connection.");
  try {
    const { state, account } = await registrationState();
    if (current !== generation) return;
    if (!trusted()) return lock();
    if (state === "empty") {
      if (revoked) {
        show(
          "Connection revoked",
          "End the session on your Bitwarden or Vaultwarden server separately. You can now enroll again.",
          "reconnect",
        );
      } else {
        show(
          "No vault connected",
          "Choose the server where your account is hosted and sign in to connect it.",
          "setup",
        );
      }
    } else if (state === "active") {
      connected(account);
    } else if (state === "incomplete") {
      byId("updates").hidden = true;
      show(
        "Enrollment needs attention",
        "Enrollment is incomplete or could not be verified. Revoke the connection to enroll again.",
        "connected",
      );
    } else {
      throw new Error("Unavailable");
    }
    if (failure) problem(failure);
    await showSaved(current);
  } catch {
    if (current === generation)
      show(
        "Connection unavailable",
        "Recludat could not check the connection. No new enrollment can start.",
        "retry",
      );
  }
}

function method() {
  const email = byId("provider").value === "1";
  byId("send").hidden = !email || sentEmail;
  byId("status").textContent = email
    ? "Enter the code from the email your server sent."
    : "Enter the current code from your authenticator app.";
  byId("code").value = "";
  byId("error").hidden = true;
}

function challenge(request, signal) {
  if (attempt?.signal !== signal || signal.aborted || committing || prompt || !trusted())
    throw new Error("Unavailable");
  const device = request.kind === "new-device-verification-required";
  const providers = request.providers;
  if (
    !device &&
    (request.kind !== "mfa-required" ||
      !Array.isArray(providers) ||
      !providers.length ||
      new Set(providers).size !== providers.length ||
      !providers.every((p) => p === 0 || p === 1))
  )
    throw new Error("Unsupported verification");

  show(
    device ? "Verify this device" : "Two-step login",
    "Enter the new-device code your server sent by email.",
    "challenge",
    "cancel",
  );
  byId("methods").hidden = device || providers.length === 1;
  byId("send").hidden = true;
  if (!device) {
    const provider = byId("provider");
    for (const option of provider.options)
      option.disabled = !providers.includes(Number(option.value));
    provider.value = providers.includes(1) && (sentEmail || providers.length === 1) ? "1" : "0";
    method();
  }
  byId("code").focus();
  return new Promise((resolve, reject) => {
    prompt = { device, providers, resolve, reject };
  });
}

function answer(send) {
  if (!prompt || !attempt || attempt.signal.aborted) return;
  if (!trusted()) return lock();
  const provider = Number(byId("provider").value);
  if (!prompt.device && !prompt.providers.includes(provider)) return;
  if (send && (prompt.device || sentEmail || provider !== 1)) return;
  const code = byId("code").value;
  if (!send && !/^[0-9]{6}$/u.test(code)) return problem("Enter exactly six digits.", "code");
  if (send) sentEmail = true;
  prompt.resolve(
    send ? { sendEmail: true } : prompt.device ? { newDeviceOtp: code } : { provider, code },
  );
  prompt = undefined;
  show(send ? "Sending code…" : "Checking code…", "Keep this page open.", "cancel");
}

function takeInput(server) {
  const input = {
    server,
    email: byId("email").value.trim(),
    password: byId("password").value,
  };
  show("Connecting…", "Keep this page open while your server verifies your sign-in.", "cancel");
  return input;
}

async function enroll() {
  if (!trusted()) return lock();
  if (byId("setup").hidden || !byId("consent").checked || attempt) return;
  withdraw();
  let server;
  try {
    server = chosen();
  } catch ({ message }) {
    return problem(message, "address");
  }
  if (!server) return problem("Select a server.", "server");
  // A script or an extension can change a field without an event.
  if (server !== named) {
    choose();
    return problem("The server changed. Check it and agree again.", "consent");
  }
  if (!byId("email").validity.valid) return problem("Enter a valid email address.", "email");
  if (!byId("password").value) return problem("Enter your master password.", "password");
  const current = ++generation;
  attempt = new AbortController();
  const { signal } = attempt;
  sentEmail = false;
  let success = false;
  let unreachable = false;
  const own = !hosts[server];
  const input = takeInput(server);
  const account = { email: input.email.toLowerCase(), server };
  try {
    success =
      (await register(input, {
        challenge: (request) => challenge(request, signal),
        signal,
        onCommit() {
          if (current !== generation || signal.aborted || committing || prompt || !trusted())
            throw new Error("Unavailable");
          committing = true;
          show(
            "Finalizing enrollment…",
            "Keep this page open. If interrupted, reopen this page to check the connection.",
          );
        },
      })) === true;
  } catch ({ message }) {
    // An interrupted attempt can have left part of the connection in place.
    unreachable = message === "unreachable";
  } finally {
    if (current === generation) {
      const submitted = committing;
      committing = false;
      attempt = undefined;
      clearPrompt();
      if (success && submitted && !signal.aborted) {
        connected(account, "Enrollment is complete. You can close this page.");
      } else if (submitted) {
        await refresh(uncertain);
      } else {
        await refresh(
          signal.aborted
            ? "Enrollment canceled."
            : unreachable
              ? "No usable answer from " + hostOf(server) + ". Check the server and its address."
              : own
                ? "Enrollment failed. Check your sign-in details and that the address matches the server's DOMAIN setting."
                : "Enrollment failed. Check the connection and your sign-in details.",
        );
      }
    }
  }
}

byId("consent").onchange = () => {
  byId("enroll").disabled = !byId("consent").checked;
};
byId("server").onchange = choose;
byId("address").oninput = choose;
byId("enroll").onclick = enroll;
byId("provider").onchange = method;
byId("send").onclick = () => answer(true);
byId("verify").onclick = () => answer(false);
byId("cancel").onclick = () => {
  if (!attempt || committing || byId("cancel").hidden) return;
  attempt.abort();
  clearPrompt();
  show("Canceling…", "Checking whether the connection was saved.");
};
byId("revoke").onclick = () => {
  if (byId("connected").hidden) return;
  if (!trusted()) return lock();
  show(
    "Revoke connection?",
    "This removes the stored session from Sync and the protected key from Vault. End the session on your Bitwarden or Vaultwarden server separately.",
    "confirmation",
  );
  byId("keep").focus();
};
byId("confirm").onclick = async () => {
  if (byId("confirmation").hidden) return;
  if (!trusted()) return lock();
  const current = ++generation;
  show("Revoking…", "Please wait while Recludat removes the connection.");
  let removed = false;
  try {
    removed = (await revoke()) === true;
  } catch {
    // Reread both halves before offering a new enrollment.
  }
  if (current === generation)
    await refresh(removed ? "" : "Revocation could not be confirmed.", removed);
};
byId("clear").onclick = () => {
  if (byId("saved").hidden) return;
  if (!trusted()) return lock();
  generation++;
  show(
    "Delete saved history?",
    "Recludat will no longer be able to restore values it has overwritten or list its past changes. Your Bitwarden vault does not change.",
    "clearing",
  );
  byId("keep-saved").focus();
};
byId("confirm-clear").onclick = async () => {
  if (byId("clearing").hidden) return;
  if (!trusted()) return lock();
  const current = ++generation;
  show("Deleting…", "Please wait while Recludat deletes the saved history.");
  let deleted = false;
  try {
    deleted = (await deleteHistory()) === true;
  } catch {
    // Count again below. The panel stays if anything remains.
  }
  if (current === generation)
    await refresh(deleted ? "" : "Deletion of the saved history could not be confirmed.");
};
for (const id of ["keep", "keep-saved", "reconnect", "retry"]) byId(id).onclick = () => refresh();
window.addEventListener("pagehide", lock);
window.addEventListener("pageshow", (event) => {
  if (event.persisted) {
    const interrupted = committing;
    committing = false;
    attempt = undefined;
    void refresh(interrupted ? uncertain : undefined);
  }
});
if (trusted()) navigator.serviceWorker?.addEventListener("controllerchange", lock);
void refresh();
