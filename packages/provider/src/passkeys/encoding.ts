// SPDX-License-Identifier: GPL-3.0-only
/*! Copyright (c) 2026 Pateat contributors.
 * Adapted for Recludat on 2026-12-20 from Pateat c109752:
 * apps/extension/src/passkeys/encoding.ts
 */

export { decodeBase64Url as fromBase64Url } from "../base64.js";
export { encodeBase64Url as toBase64Url } from "../passkeys.js";

export function concatBytes(...parts: readonly Uint8Array[]): Uint8Array<ArrayBuffer> {
  const output = new Uint8Array(parts.reduce((total, part) => total + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    output.set(part, offset);
    offset += part.length;
  }
  return output;
}

export function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) return false;
  let difference = 0;
  for (let index = 0; index < left.length; index++) difference |= left[index]! ^ right[index]!;
  return difference === 0;
}

export async function sha256(bytes: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes as Uint8Array<ArrayBuffer>));
}
