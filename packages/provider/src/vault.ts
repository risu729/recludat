// Expose the small Vault interface without publishing the generated SDK types.
import {
  initSync as initialize,
  openSnapshot as open,
  prepareChange as prepare,
} from "../../../.build/bw_client.js";

type CheckSeed = (value: string) => boolean;

export interface Snapshot {
  free(): void;
  describe(): string;
  field(id: string, slot: string, code: boolean, nowMs: number, check: CheckSeed): Promise<string>;
  signAssertion(
    id: string,
    rp: string,
    authenticator: Uint8Array,
    hash: Uint8Array,
  ): Promise<Uint8Array>;
}

export function initSync({ module }: { module: WebAssembly.Module }): void {
  initialize({ module });
}

export function openSnapshot(input: string, check: CheckSeed): Promise<Snapshot> {
  return open(input, check);
}

/** Encrypts one typed change. Returns ciphertext or a reason, never a decrypted value. */
export function prepareChange(input: string, check: CheckSeed): Promise<string> {
  return prepare(input, check);
}
