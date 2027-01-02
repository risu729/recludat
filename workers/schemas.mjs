// The shapes that several parts check: the tools, the object, the sign-in and
// the release scripts.
import * as v from "valibot";

const pattern = (expression) => v.pipe(v.string(), v.regex(expression));

/** The ID of an item, folder or user, in the small letters that Recludat uses. */
export const uuid = pattern(/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/);
/** An ID that Recludat made itself, such as that of a kept version. */
export const ownId = pattern(
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
);
/** A SHA-256, such as a snapshot. */
export const digest = pattern(/^[0-9a-f]{64}$/);
/** The ID of a Worker or of a Cloudflare account. */
export const cloudflareId = pattern(/^[0-9a-f]{32}$/);

/** Text that the provider and its apps can store without changing it. */
export const text = (max, min = 1) =>
  v.pipe(
    v.string(),
    v.minLength(min),
    v.maxLength(max),
    v.check((value) => value.isWellFormed() && !value.includes("\0")),
  );
/** The address of a site, without a username or password in it. */
export const webUri = v.pipe(
  text(2000),
  v.regex(/^https?:\/\/[^/?#@]+(?:[/?#]|$)/),
  v.check((value) => Boolean(URL.parse(value)?.hostname)),
);
