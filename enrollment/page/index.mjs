import {
  deleteVersions,
  registrationState,
  register,
  revoke,
  savedVersions,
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

function show(title, message, ...visible) {
  byId("password").value = "";
  byId("email").value = "";
  byId("server").value = "";
  byId("code").value = "";
  byId("consent").checked = false;
  byId("enroll").disabled = true;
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
  show("Enrollment unavailable", "Open this page directly in a trusted browser over HTTPS.");
}

function connected(message) {
  byId("updates").hidden = false;
  show("Vault connected", message, "connected");
}

// Shown beside the connection state. Failing to count them must not hide it.
async function showSaved(current) {
  let count = 0;
  try {
    count = await savedVersions();
  } catch {
    return;
  }
  if (current !== generation || !trusted() || count === 0) return;
  byId("saved-title").textContent =
    (count === 1 ? "1 earlier item version is" : count + " earlier item versions are") +
    " saved, encrypted, from before Recludat overwrote a value. Revoking keeps them so that they can still be restored after a new enrollment.";
  byId("saved").hidden = false;
  byId("saved").disabled = false;
}

// The deployment alone names a Vaultwarden server. The page never takes a URL.
function offer(vaultwarden) {
  const option = byId("vaultwarden");
  option.hidden = option.disabled = vaultwarden === null;
  option.value = vaultwarden ?? "";
  option.textContent = vaultwarden ? "Vaultwarden · " + new URL(vaultwarden).host : "";
}

async function refresh(failure, revoked = false) {
  if (!trusted()) return lock();
  const current = ++generation;
  show("Checking connection…", "Please wait while Recludat checks the stored connection.");
  try {
    const { state, vaultwarden } = await registrationState();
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
        offer(vaultwarden);
        show("Connect your vault", "Choose the server where your account is hosted.", "setup");
      }
    } else if (state === "active") {
      connected("Recludat has a stored connection.");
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

function takeInput() {
  const input = {
    server: byId("server").value,
    email: byId("email").value.trim(),
    password: byId("password").value,
  };
  show("Connecting…", "Keep this page open while your server verifies your sign-in.", "cancel");
  return input;
}

async function enroll() {
  if (!trusted()) return lock();
  if (byId("setup").hidden || !byId("consent").checked || attempt) return;
  byId("consent").checked = false;
  byId("enroll").disabled = true;
  if (!byId("server").value) return problem("Select a server.", "server");
  if (!byId("email").validity.valid) return problem("Enter a valid email address.", "email");
  if (!byId("password").value) return problem("Enter your master password.", "password");
  const current = ++generation;
  attempt = new AbortController();
  const { signal } = attempt;
  sentEmail = false;
  let success = false;
  try {
    success =
      (await register(takeInput(), {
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
  } catch {
    // An interrupted attempt can have left part of the connection in place.
  } finally {
    if (current === generation) {
      const submitted = committing;
      committing = false;
      attempt = undefined;
      clearPrompt();
      if (success && submitted && !signal.aborted) {
        connected("Enrollment is complete. You can close this page.");
      } else if (submitted) {
        await refresh(uncertain);
      } else {
        await refresh(
          signal.aborted
            ? "Enrollment canceled."
            : "Enrollment failed. Check the connection and your sign-in details.",
        );
      }
    }
  }
}

byId("consent").onchange = () => {
  byId("enroll").disabled = !byId("consent").checked;
};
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
    "Delete saved versions?",
    "Recludat will no longer be able to restore values it has overwritten. Your Bitwarden vault does not change.",
    "clearing",
  );
  byId("keep-saved").focus();
};
byId("confirm-clear").onclick = async () => {
  if (byId("clearing").hidden) return;
  if (!trusted()) return lock();
  const current = ++generation;
  show("Deleting…", "Please wait while Recludat deletes the saved versions.");
  let deleted = false;
  try {
    deleted = (await deleteVersions()) === true;
  } catch {
    // Count again below. The panel stays if any version remains.
  }
  if (current === generation)
    await refresh(deleted ? "" : "Deletion of the saved versions could not be confirmed.");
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
