// Public interface for encrypted Sync responses. Keep both directions on
// the same closed JOSE codec with distinct, non-interchangeable profiles.
export { sealResponse, unsealResponse } from "./protection.mjs";
