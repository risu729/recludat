// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2026 Recludat contributors. See README.md for sources and notices.
import assert from "node:assert/strict";
import { openSnapshot } from "recludat/.build/bw_client.js";
import { createClient } from "recludat/packages/client/src/index.ts";
import { exchangeManaged, scanManaged } from "recludat/workers/vault/managed.mjs";
import { origin, page } from "recludat/tests/fixtures.mjs";
import { fixtureRegex, makeBackend, password } from "recludat/tests/managed.mjs";
import {
  recordSiteValues,
  siteValue,
  siteValueChoice,
} from "pateat/apps/extension/src/page/site-values";
import { siteAccount } from "pateat/apps/extension/src/login/runtime/choice-save";
import { admitCatalog, admitContext } from "pateat/apps/extension/src/vault/recludat-catalog";
import { createRecludatSession } from "pateat/apps/extension/src/vault/recludat-session";

import { register, runCases } from "./fixtures.mjs";
import { canonicalJson } from "@pateat/contracts";
import { connectionId } from "recludat/workers/ticket.mjs";
import { createRecludatBackend } from "pateat/apps/extension/src/vault/recludat";
import { loginUsernameFieldId } from "pateat/apps/extension/src/login/vault";
import { equal, requestAll, requireMatch, username } from "./batch-host.mjs";

// A synthetic account input and observer. Run Pateat's actual recorder,
// one-value/one-match comparison, and case folding in this isolated process.
function compareDocument(behavior, names, oracle) {
  const window = { addEventListener() {}, removeEventListener() {} };
  const pending = [];
  globalThis.HTMLInputElement = class {
    constructor(value) {
      this.value = value;
    }
    getAttribute(name) {
      return name === "type" ? "text" : this.value;
    }
  };
  globalThis.MutationObserver = class {
    observe() {}
    disconnect() {}
    takeRecords() {
      return pending.splice(0);
    }
  };
  const stop = recordSiteValues({}, window);
  try {
    const value =
      behavior === "no-match"
        ? oracle + " "
        : oracle.replace(/[a-z]/gu, (letter) => letter.toUpperCase());
    const inputs = [new HTMLInputElement(value)];
    if (behavior === "conflicting-inputs") inputs.push(new HTMLInputElement(oracle + " "));
    pending.push(...inputs.map((target) => ({ type: "attributes", target })));
    if (behavior === "user-edited") {
      requireMatch(siteValue(window, inputs[0]) === value);
      stop();
      inputs[0].value = oracle + " ";
    }
    const index = siteValueChoice(window, inputs, names);
    return index === undefined ? { ok: false, spent: true } : { ok: true, index };
  } finally {
    stop();
    delete globalThis.MutationObserver;
    delete globalThis.HTMLInputElement;
  }
}

async function scenario(
  t,
  enrollment,
  { size = 4, count = 2, mode = "selected", fault = "", behavior = "spent" },
  local,
) {
  const oracle = local.items[0].login.username;
  const alternative = local.items[0].name;
  const eligible = count + Number(fault === "unchosen" || fault === "unknown-command");
  const { session, sync, store, source } = await register(t, enrollment, size, eligible);
  const emptyFirst = behavior === "empty-position";
  const distinct = ["pick-second", "no-match", "user-edited", "conflicting-inputs"].includes(
    behavior,
  );
  if (distinct || fault === "empty-value") {
    // Use the same public fixture's synthetic label for the first username.
    // Every private read still requests exactly login.username.
    const first = sync.raw.sync.ciphers[0];
    first.login = { ...first.login, username: distinct ? first.name : null };
    first.data = JSON.stringify({ ...JSON.parse(first.data), ...first.login });
  }
  const { context } = makeBackend({}, session);
  const account = { connectionId, userId: session.userId, server: "cloud-us" };
  const metrics = {
    size,
    count,
    mode,
    ...(fault ? { fault } : { behavior }),
    cold: { offsets: [] },
    scans: 0,
    plans: 0,
    batches: 0,
    reads: 0,
    opens: 0,
    ciphers: 0,
    checks: 0,
    pulls: 0,
    confirmations: 0,
    hostReplies: 0,
    delivered: 0,
    messages: 0,
  };
  const abort = new AbortController();
  const live = {
    document: {
      tabId: context.tabId,
      frameId: context.frameId,
      documentId: context.documentId,
      origin,
    },
    path: new URL(page).pathname,
    token: "synthetic-operation",
  };
  const deps = {
    store,
    source: {
      pull(...args) {
        metrics.pulls++;
        return source.pull(...args);
      },
      confirm(...args) {
        metrics.confirmations++;
        return source.confirm(...args);
      },
    },
    openSnapshot(raw, ...args) {
      metrics.opens++;
      metrics.ciphers += JSON.parse(raw).ciphers.length;
      return openSnapshot(raw, ...args);
    },
  };
  let catalogReply;
  sync.calls.length = 0;
  // A real, complete cold scan under the extension's registered connection.
  const owner = createRecludatSession({
    ...account,
    keyGeneration: session.keyGeneration,
    async scan(previous, signal) {
      if (previous !== null) {
        requireMatch(mode === "serial");
        metrics.scans++;
      }
      const reply = await scanManaged(deps, session, previous, (send) =>
        createClient({
          ...session,
          exchange(raw, assertion) {
            requireMatch(previous === null);
            metrics.cold.offsets.push(JSON.parse(raw).action.offset);
            return send(raw, assertion);
          },
        }).catalog(signal),
      );
      if (previous === null) catalogReply = reply;
      else requireMatch(reply.kind === "unchanged");
      return reply;
    },
    selection(rev) {
      requireMatch(mode === "serial");
      return createClient({
        ...session,
        async exchange(raw, assertion) {
          const { action } = JSON.parse(raw);
          requireMatch(action.slot === username && action.op === "field" && !action.code);
          const result = await exchangeManaged(deps, session, rev, raw, assertion);
          metrics.reads++;
          metrics.hostReplies++;
          return result;
        },
      });
    },
  });
  t.after(() => owner.close());
  const matcher = owner.backend({
    current: async () => structuredClone(context),
    regex: fixtureRegex,
  });
  const auth = await matcher.candidates(password);
  assert.equal(auth.kind, "ready");
  assert.equal(auth.choices.length, eligible);
  metrics.cold.sync = sync.calls.length;
  metrics.cold.opens = metrics.opens;
  assert.deepEqual(metrics.cold, {
    offsets: Array.from({ length: Math.ceil(size / 64) }, (_, i) => i * 64),
    sync: 1,
    opens: 1,
  });
  const { catalog: raw, revision } = catalogReply;
  const authorized = Object.freeze(
    auth.choices.slice(0, count).map((c) => Object.freeze({ connectionId, itemId: c.id })),
  );
  const ids = authorized.map((c) => c.itemId);
  const { catalog } = admitCatalog(raw, account, context);
  if (emptyFirst) {
    // A missing field ID is different from an empty built-in field. Exercise
    // the existing caller's empty placeholder path with a synthetic projection.
    const item = catalog.connections[0].items.find((item) => item.id === ids[0]);
    item.fields = item.fields.filter((f) => f.id !== username);
  }
  if (fault === "policy" || fault === "excluded-field") {
    context.settings.itemPolicies.push({
      ...account,
      provider: "bitwarden",
      itemId: ids[1],
      itemName: "Synthetic",
      selected: false,
      excluded: fault === "policy",
      excludedFields: fault === "excluded-field" ? [username] : [],
    });
    delete context.settings.itemPolicies.at(-1).connectionId;
  }
  const baseline = canonicalJson(admitContext(structuredClone(context)));
  const document = canonicalJson(live);
  const candidates = structuredClone(authorized);
  let active = true;
  let consumed = false;
  function guard() {
    metrics.checks++;
    requireMatch(active && !abort.signal.aborted);
    requireMatch(canonicalJson(live) === document);
    requireMatch(canonicalJson(admitContext(context)) === baseline);
    requireMatch(
      context.destination === live.document.origin &&
        context.documentId === live.document.documentId,
    );
    requireMatch(
      context.tabId === live.document.tabId && context.frameId === live.document.frameId,
    );
    requireMatch(equal(candidates, authorized));
    // Synchronous checks cover active phase and key generation only.
    // The earlier authenticated pulls and control.confirm cover content.
    for (const half of [store, sync.store]) {
      const status = half.status();
      requireMatch(status.id === session.keyGeneration && status.phase === "active");
    }
  }

  const plan = [];
  const markers = new Map();
  let currentId;
  const planning = createRecludatBackend({
    ...account,
    regex: fixtureRegex,
    current: async () => {
      guard();
      return structuredClone(context);
    },
    client: {
      async catalog() {
        guard();
        return raw;
      },
      catalogSignal() {
        return abort.signal;
      },
      async field(selected, id, slot, code) {
        guard();
        requireMatch(!consumed && currentId === id && slot === username && code === false);
        requireMatch(selected.connectionId === connectionId && selected.userId === session.userId);
        requireMatch(
          selected.keyGeneration === session.keyGeneration &&
            selected.snapshotId === revision.snapshotId,
        );
        requireMatch(ids.includes(id) && !plan.some((g) => g.id === id) && plan.length < 32);
        const marker = crypto.randomUUID();
        markers.set(marker, id);
        plan.push(Object.freeze({ id }));
        metrics.plans++;
        return { kind: "text", value: marker };
      },
      assertion() {
        throw new Error("No assertion during username planning");
      },
    },
  });
  async function fields(input) {
    guard();
    requireMatch(input.fieldId === username && !input.code && input.account.origin === origin);
    currentId = input.account.itemId;
    const marker = await planning.loginField(input);
    guard();
    requireMatch(markers.get(marker) === currentId);
    currentId = undefined;
    return marker;
  }
  sync.calls.length = 0;
  metrics.opens = metrics.ciphers = metrics.pulls = metrics.confirmations = 0;
  let injected = false;
  const inject = () => {
    injected = true;
  };
  if (fault === "unchosen") {
    inject();
    candidates[1].itemId = auth.choices[2].id;
  }
  if (fault === "unmatched") {
    inject();
    candidates[1].itemId = sync.raw.sync.ciphers.at(-1).id;
  }
  if (fault === "duplicate") {
    inject();
    candidates[1].itemId = candidates[0].itemId;
  }
  if (fault === "mixed-account") {
    inject();
    candidates[1].connectionId = "other";
  }
  if (fault === "policy" || fault === "excluded-field" || fault === "empty-value") inject();
  async function intervene(when, messages) {
    if (!fault || injected) return;
    if (when === "requests") {
      const request = JSON.parse(messages[1]);
      if (fault === "unknown-command") request.action.item = auth.choices[2].id;
      else if (fault === "other-slot") request.action.slot = "login.password";
      else if (fault === "other-connection") request.connectionId = "other";
      else if (fault === "wrong-snapshot") request.stamp.snapshotId = crypto.randomUUID();
      else if (fault === "wrong-user") request.userId = crypto.randomUUID();
      else if (fault === "wrong-key") request.stamp.keyGeneration = crypto.randomUUID();
      else if (fault === "wrong-content") {
        inject();
        revision.content = "0".repeat(64);
        return;
      } else if (fault === "reverse-list") {
        inject();
        messages.reverse();
        return;
      } else return;
      messages[1] = JSON.stringify(request);
    } else if (when === "second") {
      if (fault === "abort") abort.abort();
      else if (fault === "partial") {
        inject();
        throw new Error("synthetic break");
      } else if (fault === "document") context.documentId = context.topDocumentId = "another";
      else if (fault === "frame") live.document.frameId = 17;
      else if (fault === "origin") live.document.origin = "https://other.invalid";
      else if (fault === "cross-top") context.topUrl = "https://other.invalid/";
      else if (fault === "quarantine") context.quarantinedItemIds.push(ids[0]);
      else if (fault === "not-ready") context.ready = false;
      else if (fault === "attempt") live.token = "replacement-attempt";
      else if (fault === "approval") context.settings.repromptSites = [];
      else if (fault === "attempt-binding")
        context.attempt = {
          id: "login-1",
          connectionId,
          itemId: ids[1],
          snapshotId: revision.snapshotId,
        };
      else if (fault === "close") {
        owner.close();
        abort.abort();
        active = false;
      } else return;
    } else if (when === "host") {
      if (fault === "host-abort") abort.abort();
      else if (fault === "host-revocation") sync.store.revoke(sync.id);
      else return;
    } else if (when === "before-final") {
      // Edit an unrelated item. This is invisible to local confirmation
      // until the authenticated source is actually polled again.
      if (fault === "changed-provider" || fault === "changed-selection") {
        if (fault === "changed-provider") sync.raw.sync.ciphers.pop();
        else sync.raw.sync.ciphers.shift();
        metrics.storesStillConfirmed = await messages.control.confirm(
          connectionId,
          messages.stamp,
          messages.record.digest,
        );
      } else if (fault === "offline")
        sync.store.fetch = async () => new Response(null, { status: 503 });
      else if (fault === "revoked-sync") sync.store.revoke(sync.id);
      else if (fault === "revoked-vault") store.revoke(sync.id);
      else return;
    } else if (when === "after-final") {
      if (fault === "truncated") messages.pop();
      else if (fault === "reordered") messages.reverse();
      else if (fault === "late-sync-revoke") sync.store.revoke(sync.id);
      else if (fault === "late-vault-revoke") store.revoke(sync.id);
      else if (fault === "late-abort") abort.abort();
      else if (fault === "malformed") {
        const r = JSON.parse(messages[1]);
        r.result = { kind: "boolean", checked: true };
        messages[1] = JSON.stringify(r);
      } else return;
    } else return;
    inject();
  }

  let observed;
  const rt = {
    fields: mode === "serial" ? matcher.loginField : fields,
    async beforeSend(send, target, message) {
      if (mode === "serial") {
        metrics.delivered = message.usernames.filter(Boolean).length;
        return send(rt, target, message);
      }
      let batch;
      try {
        guard();
        requireMatch(!consumed && target === live && message.type === "login.site.account");
        consumed = true;
        const slots = message.usernames;
        requireMatch(slots.length === ids.length && slots.length <= 32 && slots.length > 0);
        let n = 0;
        for (const [i, token] of slots.entries()) {
          if (!token) {
            requireMatch(!loginUsernameFieldId(catalog.connections[0], ids[i]));
            continue;
          }
          requireMatch(markers.get(token) === ids[i] && plan[n++]?.id === ids[i]);
        }
        requireMatch(n === plan.length);
        if (plan.length > 0) {
          batch = await requestAll({
            deps,
            session,
            revision,
            plan,
            metrics,
            guard,
            intervene,
            mode,
          });
          guard();
          requireMatch(batch.values.length === plan.length);
          await batch.confirm();
        }
        // Cross the same promise-continuation boundary as a final document check.
        const check = Promise.withResolvers();
        const last = check.promise.then(guard);
        check.resolve();
        if (fault === "queued-abort")
          queueMicrotask(() => {
            inject();
            abort.abort();
          });
        if (fault === "queued-navigation")
          queueMicrotask(() => {
            inject();
            context.documentId = "changed";
          });
        await last;
        guard();
        let j = 0;
        for (const [i, token] of slots.entries()) if (token) slots[i] = batch.values[j++];
        metrics.delivered = j;
        return send(rt, target, message);
      } finally {
        batch?.values.fill("");
        markers.clear();
        plan.length = 0;
      }
    },
  };
  globalThis.compareDocument = (tab, message, destination) => {
    metrics.messages++;
    requireMatch(
      tab === context.tabId &&
        destination.documentId === context.documentId &&
        destination.frameId === context.frameId &&
        message.token === live.token,
    );
    requireMatch(message.type === "login.site.account" && message.usernames.length === count);
    observed = message.usernames;
    requireMatch(
      observed.every((s, i) =>
        emptyFirst && i === 0
          ? s === ""
          : Boolean(s) && s === (distinct && i === 0 ? alternative : oracle) && !markers.has(s),
      ),
    );
    metrics.distinct = new Set(observed.filter(Boolean)).size;
    const answer = compareDocument(behavior, observed, oracle);
    metrics.comparison = answer.ok ? answer.index : null;
    return answer;
  };
  let selected;
  try {
    selected = await siteAccount(
      rt,
      { ok: true, snapshot: { settings: structuredClone(context.settings) }, catalog },
      live,
      candidates,
      [{}],
    );
  } finally {
    active = false;
    abort.abort();
    markers.clear();
    plan.length = 0;
  }
  metrics.sync = sync.calls.length;
  metrics.cleared = observed?.every((s) => s === "") ?? null;
  if (fault) {
    assert(injected, fault);
    assert.equal(selected, undefined, fault);
    assert.equal(metrics.messages, 0, fault);
    assert.equal(metrics.delivered, 0, fault);
    assert.equal(
      metrics.hostReplies,
      ["queued-abort", "queued-navigation"].includes(fault) ? count : 0,
      fault,
    );
    assert.equal(live.siteAsked, undefined, fault);
    if (
      [
        "unknown-command",
        "other-slot",
        "other-connection",
        "wrong-snapshot",
        "wrong-user",
        "wrong-key",
        "reverse-list",
        "unmatched",
        "unchosen",
        "duplicate",
        "mixed-account",
        "policy",
        "excluded-field",
      ].includes(fault)
    ) {
      assert.equal(metrics.reads, 0, fault);
      assert.equal(metrics.sync, 0, fault);
    }
    if (fault === "changed-provider" || fault === "changed-selection") {
      assert.equal(metrics.storesStillConfirmed, true);
      assert.equal(metrics.providerChanged, true);
      assert.equal(metrics.sync, 2);
      assert.equal(metrics.reads, count);
    }
  } else if (count > 32) {
    assert.equal(
      metrics.batches + metrics.messages + metrics.opens + metrics.plans + metrics.sync,
      0,
    );
    assert.equal(selected, undefined);
  } else {
    const expected = count - Number(emptyFirst);
    assert.equal(metrics.messages, 1);
    assert.equal(metrics.batches, mode === "serial" ? 0 : 1);
    assert.equal(metrics.scans, mode === "serial" ? 2 * expected : 0);
    assert.equal(metrics.hostReplies, expected);
    assert.equal(metrics.cleared, true);
    assert.equal(metrics.delivered, expected);
    assert.equal(metrics.distinct, distinct ? 2 : 1);
    assert.equal(metrics.sync, mode === "serial" ? 3 * expected : 2);
    assert.equal(metrics.pulls, metrics.sync);
    assert.equal(metrics.reads, expected);
    assert.equal(metrics.opens, mode === "selected" ? 1 : expected);
    assert.equal(metrics.ciphers, expected);
    assert.equal(live.siteAsked, true);
    if (emptyFirst || behavior === "pick-second") assert.deepEqual(selected, authorized[1]);
    else assert.equal(selected, undefined);
  }
  return metrics;
}

const cases = [
  { size: 129, count: 32 },
  { size: 129, count: 2 },
  { size: 129, count: 33 },
  { behavior: "empty-position" },
  { behavior: "pick-second" },
  { behavior: "no-match" },
  { behavior: "user-edited" },
  { behavior: "conflicting-inputs" },
  ...[
    "empty-value",
    "unchosen",
    "unmatched",
    "duplicate",
    "mixed-account",
    "policy",
    "excluded-field",
    "unknown-command",
    "other-slot",
    "other-connection",
    "wrong-snapshot",
    "wrong-user",
    "wrong-key",
    "reverse-list",
    "abort",
    "partial",
    "document",
    "frame",
    "origin",
    "cross-top",
    "quarantine",
    "not-ready",
    "attempt",
    "attempt-binding",
    "close",
    "approval",
    "changed-provider",
    "changed-selection",
    "wrong-content",
    "offline",
    "revoked-sync",
    "revoked-vault",
    "truncated",
    "reordered",
    "late-sync-revoke",
    "late-vault-revoke",
    "late-abort",
    "malformed",
    "host-abort",
    "host-revocation",
    "queued-abort",
    "queued-navigation",
  ].map((fault) => ({ fault })),
];
const runs = [
  ...cases
    .filter((c) => !c.fault || c.fault === "empty-value")
    .map((config) => ({ ...config, mode: "serial" })),
  ...["separate", "selected"].flatMap((mode) => cases.map((config) => ({ ...config, mode }))),
];
await runCases(runs, scenario);
