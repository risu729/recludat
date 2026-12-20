import type * as Pinned from "@bitwarden/sdk-internal";
import type { RequiredDeep } from "type-fest";
import { expect, expectTypeOf, it } from "vitest";
import { memoryBridge } from "./crypto-bridge.js";
import type { LocalCryptoSdk, WasmStateBridge } from "./crypto-sdk.js";
import type * as Local from "./crypto-types.js";

// Keep these checks in the source typecheck. A consumer cannot resolve the
// internal SDK and should see only the provider's own declarations.
type ProviderData = [
  Local.UserId,
  Local.WrappedAccountCryptographicState,
  Local.MasterPasswordUnlockData,
  Local.InitOrgCryptoRequest,
  Local.Cipher,
  Local.CipherView,
  Local.Folder,
  Local.Collection,
  WasmStateBridge,
];
type PinnedData = [
  Pinned.UserId,
  Pinned.WrappedAccountCryptographicState,
  Pinned.MasterPasswordUnlockData,
  Pinned.InitOrgCryptoRequest,
  Pinned.Cipher,
  Pinned.CipherView,
  Pinned.Folder,
  Pinned.Collection,
  Pinned.WasmStateBridge,
];

it("keeps the data contract compatible with the pinned SDK in both directions", () => {
  expectTypeOf<typeof Pinned>().toExtend<LocalCryptoSdk>();
  expectTypeOf<ProviderData>().toExtend<PinnedData>();
  expectTypeOf<PinnedData>().toExtend<ProviderData>();
  // Also catch additions and removals of optional fields, including nested ones.
  expectTypeOf<RequiredDeep<ProviderData>>().toExtend<RequiredDeep<PinnedData>>();
  expectTypeOf<RequiredDeep<PinnedData>>().toExtend<RequiredDeep<ProviderData>>();
  expectTypeOf<string>().not.toExtend<Local.EncString>();
  expectTypeOf<Local.UserId>().not.toExtend<NonNullable<Local.Cipher["id"]>>();
});

it("keeps bridge slots isolated and clears them with their session", async () => {
  const first = memoryBridge();
  const second = memoryBridge();
  await first.bridge.set_pin_length(6);
  await first.bridge.set_kdf_config({ pBKDF2: { iterations: 100_000 } });
  expect(await first.bridge.get_pin_length()).toBe(6);
  expect(await second.bridge.get_pin_length()).toBeNull();
  await first.bridge.clear_pin_length();
  expect(await first.bridge.get_pin_length()).toBeNull();
  expect(await first.bridge.get_kdf_config()).toEqual({ pBKDF2: { iterations: 100_000 } });
  await first.bridge.set_pin_length(4);
  first.clear();
  expect(await first.bridge.get_pin_length()).toBeNull();
  expect(await first.bridge.get_kdf_config()).toBeNull();
});
