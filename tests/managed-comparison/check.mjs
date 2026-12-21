// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2026 Recludat contributors. See README.md for sources and notices.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

export function records(sample) {
  return readFileSync(new URL(`../../docs/research/managed-${sample}.jsonl`, import.meta.url));
}

function read(sample, count) {
  const rows = records(sample)
    .toString("utf8")
    .trimEnd()
    .split("\n")
    .map((line) => JSON.parse(line));
  assert.equal(rows.length, count);
  for (const row of rows) {
    assert.equal(row.cold.sync, 1);
    assert.equal(row.cold.opens ?? row.cold.opened, 1);
    assert.deepEqual(row.cold.offsets, row.size === 129 ? [0, 64, 128] : [0]);
  }
  return rows;
}

const scans = read("scan", 8);
assert.deepEqual(
  scans
    .filter((r) => r.count === 32)
    .map(({ reuse, warm: w }) => [
      reuse,
      w.scans,
      w.unchanged,
      w.pages,
      w.fields,
      w.opened,
      w.sync,
      w.messages,
      w.received,
    ]),
  [
    [false, 64, 0, 192, 32, 96, 96, 1, 32],
    [true, 64, 64, 0, 32, 32, 96, 1, 32],
  ],
);
const interrupted = scans.filter((r) => r.interrupt);
assert.equal(interrupted.length, 4);
assert(interrupted.every(({ warm }) => warm.fields === 1 && !warm.messages));

const batches = read("batch", 109);
assert.deepEqual(
  batches
    .filter((r) => r.count === 32)
    .map((r) => [
      r.mode,
      r.scans,
      r.checks,
      r.pulls,
      r.sync,
      r.confirmations,
      r.opens,
      r.ciphers,
      r.reads,
      r.messages,
      r.delivered,
    ]),
  [
    ["serial", 64, 0, 96, 96, 96, 32, 32, 32, 1, 32],
    ["separate", 0, 467, 2, 2, 68, 32, 32, 32, 1, 32],
    ["selected", 0, 499, 2, 2, 68, 1, 32, 32, 1, 32],
  ],
);
const serial = batches.filter((r) => r.mode === "serial");
assert.equal(serial.length, 9);
for (const reference of serial) {
  const peers = batches.filter((r) =>
    ["size", "count", "behavior", "fault"].every((key) => r[key] === reference[key]),
  );
  assert.deepEqual(
    peers.map((r) => r.mode),
    ["serial", "separate", "selected"],
  );
  for (const sample of peers) {
    for (const key of ["messages", "delivered", "distinct", "comparison", "cleared"])
      assert.equal(sample[key], reference[key]);
  }
}
const faults = batches.filter((r) => r.fault);
assert.equal(faults.length, 85);
assert.equal(faults.filter((r) => r.hostReplies > 0).length, 4);
for (const row of faults) {
  assert.equal(row.messages, 0);
  assert.equal(row.delivered, 0);
  assert.equal(row.cleared, null);
  const late = row.fault === "queued-abort" || row.fault === "queued-navigation";
  assert.equal(row.hostReplies, late ? 2 : 0);
  if (row.fault === "offline") assert.deepEqual([row.pulls, row.sync], [2, 1]);
  if (row.fault === "changed-provider" || row.fault === "changed-selection") {
    assert(row.storesStillConfirmed && row.providerChanged);
    assert.equal(row.sync, 2);
  }
}
if (import.meta.main) console.log("Checked 8 scan records and 109 comparison records");
