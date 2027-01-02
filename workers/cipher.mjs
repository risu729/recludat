// Compare encrypted items without opening them. The rules are in
// crates/recludat-core/src/item.rs. They need no key.
import { contentDigest, digest, foldersDigest, isComplete } from "../.build/bw_client.js";

/** The digest of any part of the encrypted account. */
export function digestOf(value) {
  return digest(JSON.stringify(value));
}

/** The digest of what the owner has stored in an item or folder, without the properties in `ignored`. */
export function contentOf(item, ignored = []) {
  return contentDigest(JSON.stringify(item), ignored);
}

/** The digest of the folders in any order. */
export function foldersOf(folders) {
  return foldersDigest(JSON.stringify(folders));
}

/** Whether the admitted copy of an item carries all that the provider returned. */
export function complete(raw, admitted) {
  return isComplete(JSON.stringify(raw), JSON.stringify(admitted));
}
