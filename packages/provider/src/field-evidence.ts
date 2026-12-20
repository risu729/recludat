// SPDX-License-Identifier: GPL-3.0-only
/*! Copyright (c) 2026 Pateat contributors.
 * Adapted for Recludat on 2026-12-20 from Pateat c109752:
 * apps/extension/src/connections/field-evidence.ts, packages/contracts/src/canonical-json.ts
 * and the timestamp check in packages/contracts/src/settings/schema-primitives.ts
 */

import type { PreparedBitwardenAccount } from "./account-types.js";

/**
 * Canonical JSON for plain JSON-shaped data, without cycles or custom toJSON methods.
 * Object keys use code-unit order, including integer-like keys. Omit undefined object
 * members. Keep array order, with undefined elements and holes as null.
 * Like JSON.stringify, an undefined root has no representation.
 */
function canonicalJson(value: unknown): string | undefined {
  if (Array.isArray(value))
    return `[${Array.from(value, (member) => canonicalJson(member) ?? "null").join(",")}]`;
  if (value && typeof value === "object")
    return `{${Object.entries(value)
      .filter(([, member]) => member !== undefined)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
      .map(([key, member]) => `${JSON.stringify(key)}:${canonicalJson(member)}`)
      .join(",")}}`;
  return JSON.stringify(value);
}

/** Accept the provider's zoned timestamp, preserving up to nine fractional digits. */
function validInstant(value: string): boolean {
  const match = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})$/.exec(
    value,
  );
  if (!match) return false;
  const milliseconds = Date.parse(`${match[1]}${match[3]}`);
  if (Number.isNaN(milliseconds)) return false;
  // Date.parse rolls a day past the month's end over (February 30 is March 2).
  const [year, month, day] = value.slice(0, 10).split("-").map(Number) as [number, number, number];
  return new Date(Date.UTC(year, month - 1, day)).getUTCDate() === day;
}

type Cipher = PreparedBitwardenAccount["ciphers"][number];
export type ItemEvidence = { evidence: string; revisionDate?: string };

/** Prefixes evidence with the provider and its serialization, so a later format differs. */
const EVIDENCE_PREFIX = "bitwarden-v1:sha256:";

/**
 * Sealed ciphers store custom fields inside `data`. Other ciphers use the encrypted `fields`.
 * Bind the evidence to the key and organization that determine how those fields decrypt.
 */
function cipherEvidence(cipher: Cipher): unknown {
  let sealed = false;
  if (cipher.data) {
    try {
      sealed = Object.hasOwn(JSON.parse(cipher.data), "format_version");
    } catch {
      return undefined;
    }
  }
  return {
    ...(sealed ? { data: cipher.data } : { fields: cipher.fields ?? [] }),
    key: cipher.key ?? null,
    organizationId: cipher.organizationId ?? null,
  };
}

/** Pateat ADR 0023 evidence for one admitted cipher. Retention and review belong to the caller. */
export async function cipherFieldEvidence(cipher: Cipher): Promise<ItemEvidence | undefined> {
  const material = cipherEvidence(cipher);
  if (material === undefined) return undefined;
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(canonicalJson(material)),
  );
  const hex = [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0"));
  const revisionDate =
    typeof cipher.revisionDate === "string" &&
    cipher.revisionDate.length <= 64 &&
    validInstant(cipher.revisionDate)
      ? cipher.revisionDate
      : undefined;
  return {
    evidence: `${EVIDENCE_PREFIX}${hex.join("")}`,
    ...(revisionDate === undefined ? {} : { revisionDate }),
  };
}
