import { parse } from "tldts";
import * as v from "valibot";

import { failure, type BitwardenResult } from "./errors.js";

type UriMatchMode = 0 | 1 | 2 | 3 | 4 | 5;
/** Matching context retained with one prepared account/snapshot. Never fetched separately. */
export interface BitwardenUriMatchContext {
  /** Normalized direct groups from that sync, or unavailable when its DTO was not admitted. */
  readonly equivalentDomains: readonly (readonly string[])[] | "unavailable";
  /** Enforced organization default, Domain without one; unavailable when policies conflict. */
  readonly defaultMatch: UriMatchMode | "unavailable";
}
export type UriMatchOptions =
  | {
      /** Effective setting/policy from the same trusted account as these decrypted URIs. */
      readonly defaultMatch?: UriMatchMode | null;
      /** Received sync domains DTO from that account/snapshot. No global list is fetched. */
      readonly domains?: unknown;
    }
  | { readonly context: BitwardenUriMatchContext };

export interface UriMatchEvaluation {
  readonly matched: boolean;
  /** Descriptive only: matching never authorizes release to this origin. */
  readonly targetOrigin: string;
  readonly matches: readonly { readonly uriIndex: number; readonly match: 0 | 1 | 2 | 3 | 4 }[];
  readonly unavailableUris: readonly {
    readonly uriIndex: number;
    readonly reason: UriUnavailableReason;
  }[];
}
type UriUnavailableReason =
  | "unsupported-uri-match"
  | "regex-unevaluated"
  | "unsupported-uri-scheme"
  | "invalid-uri"
  | "default-match-unavailable"
  | "equivalent-domains-unavailable";

const maxUris = 1000;
/** A saved item URI; the Bitwarden server stores at most 10,000 encrypted characters. */
const maxUrlLength = 8192;
/**
 * A page URL, which Bitwarden clients match at any length. Chromium refuses URLs longer
 * than this (`url::kMaxURLChars`), so no page Pateat can see is longer.
 */
export const maxTargetUrlLength = 2 * 1024 * 1024;
const maxGroups = 1000;
const maxDomainMembers = 10_000;
const maxHostLength = 253;
const hostText = v.pipe(v.string(), v.minLength(1), v.maxLength(maxHostLength));
// Entries are checked one by one later, so one bad entry does not void its groups.
const groupSchema = v.array(v.string());
const domainsSchema = v.object({
  equivalentDomains: v.nullable(v.array(groupSchema)),
  globalEquivalentDomains: v.nullable(
    v.array(
      v.object({
        type: v.pipe(v.number(), v.integer(), v.minValue(0)),
        domains: groupSchema,
        excluded: v.boolean(),
      }),
    ),
  ),
});
const modes = [0, 1, 2, 3, 4, 5] as const;
const optionsSchema = v.union([
  v.strictObject({
    defaultMatch: v.nullish(v.picklist(modes)),
    domains: v.optional(v.unknown()),
  }),
  v.strictObject({ context: v.unknown() }),
]);
const contextSchema = v.strictObject({
  equivalentDomains: v.union([
    v.literal("unavailable"),
    v.pipe(
      v.array(v.pipe(v.array(hostText), v.maxLength(maxDomainMembers))),
      v.maxLength(maxGroups),
    ),
  ]),
  defaultMatch: v.union([v.literal("unavailable"), v.picklist(modes)]),
});
const uriSchema = v.object({
  uri: v.nullish(v.pipe(v.string(), v.maxLength(maxUrlLength))),
  match: v.nullish(v.pipe(v.number(), v.integer(), v.minValue(0))),
});
const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" &&
  value !== null &&
  !Array.isArray(value) &&
  (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null);
const controlled = (value: string) => /\p{Cc}/u.test(value);
// Parsers disagree on a backslash in the authority and WHATWG rewrites it in the path; it
// stays as is in the query and fragment, where the pinned client compares raw strings.
const backslashBeforeQuery = (value: string) => (value.split(/[?#]/u, 1)[0] ?? "").includes("\\");
const ambiguous = (value: string) => controlled(value) || backslashBeforeQuery(value);
const hasHostnameLabels = (hostname: string) =>
  hostname.startsWith("[") ||
  hostname
    .replace(/\.$/u, "")
    .split(".")
    .every((label) => label.length > 0);

function webUrl(value: string, allowBareHost: boolean, maxLength = maxUrlLength): URL | undefined {
  if (!value || value.length > maxLength || controlled(value)) return undefined;
  if (!allowBareHost && /\s/u.test(value)) return undefined;
  let candidate = value.trim();
  if (!allowBareHost && backslashBeforeQuery(candidate)) return undefined;
  if (allowBareHost && !candidate.includes("://") && candidate.includes(".")) {
    // The pinned client's tldts (its Domain match) ends a bare host only at `/`, `?` or `#`,
    // so it reads `bank.example\@evil.test` as `evil.test` where WHATWG (its Host match) reads
    // `bank.example`. After that point, and anywhere after an http(s) scheme, both end the
    // host at the backslash, as in `https://bank.example\@evil.test` for `bank.example`.
    // tldts also skips slashes and backslashes after `https:/`, which WHATWG reads as host
    // `https` here.
    if (/^[^/?#]*\\/u.test(candidate)) return undefined;
    if (/^https?:/iu.test(candidate) && backslashBeforeQuery(candidate)) return undefined;
    candidate = `http://${candidate}`;
  }
  if (!/^https?:\/\/[^/]/iu.test(candidate)) return undefined;
  const authority = /^https?:\/\/([^/\\?#]*)/iu.exec(candidate)?.[1];
  if (!authority || authority.includes("@")) return undefined;
  const url = URL.parse(candidate);
  if (!url) return undefined;
  if (url.username || url.password || !url.hostname || !hasHostnameLabels(url.hostname))
    return undefined;
  return url;
}

/**
 * The registrable domain Bitwarden's Domain match compares (public and private suffixes,
 * from tldts), the host itself for `localhost`, an IP address or an IPv6 literal, or
 * `undefined` when the host has none, such as a bare public suffix.
 */
export function domainKey(url: URL): string | undefined {
  const hostname = url.hostname.replace(/\.$/u, "");
  // URL has already validated and canonicalized the address, including IPv6 brackets.
  if (hostname === "localhost" || hostname.startsWith("[")) return hostname;
  const result = parse(hostname, { extractHostname: false, allowPrivateDomains: true });
  return result.isIp ? hostname : (result.domain ?? undefined);
}

function equivalentHostname(value: string): string | undefined {
  if (value !== value.trim() || ambiguous(value) || /[/@?#]/u.test(value)) return undefined;
  const url = URL.parse(`https://${value}`);
  if (!url) return undefined;
  if (
    !url.hostname ||
    !hasHostnameLabels(url.hostname) ||
    url.port ||
    url.username ||
    url.password ||
    url.pathname !== "/"
  )
    return undefined;
  // Equivalent groups contain domain names, not service ports or URLs.
  if (!value.startsWith("[") && value.includes(":")) return undefined;
  return url.hostname.replace(/\.$/u, "");
}

function equivalentGroups(input: unknown): string[][] | undefined {
  if (input == null) return [];
  if (!isRecord(input)) return undefined;
  const user = input["equivalentDomains"];
  const global = input["globalEquivalentDomains"];
  if ((user !== null && !Array.isArray(user)) || (global !== null && !Array.isArray(global)))
    return undefined;
  if ((user?.length ?? 0) + (global?.length ?? 0) > maxGroups) return undefined;
  let total = 0;
  for (const group of [
    ...(user ?? []),
    ...(global ?? []).map((entry: unknown) => (isRecord(entry) ? entry["domains"] : undefined)),
  ]) {
    if (!Array.isArray(group)) return undefined;
    total += group.length;
    if (total > maxDomainMembers) return undefined;
  }
  const parsed = v.safeParse(domainsSchema, input);
  if (!parsed.success) return undefined;
  const groups = [
    ...(parsed.output.equivalentDomains ?? []),
    ...(parsed.output.globalEquivalentDomains ?? [])
      .filter((entry) => !entry.excluded)
      .map((entry) => entry.domains),
  ];
  const normalized: string[][] = [];
  for (const group of groups) {
    const values: string[] = [];
    for (const value of group) {
      // As in the official clients, which compare raw strings, an entry that is not a
      // hostname can never match, so it is ignored instead of voiding every group.
      if (value.length === 0 || value.length > maxHostLength) continue;
      const hostname = equivalentHostname(value);
      if (hostname && hostname.length <= maxHostLength) values.push(hostname);
    }
    normalized.push(values);
  }
  return normalized;
}

type MatchingSettings = {
  defaultMatch: UriMatchMode | "unavailable";
  groups: string[][] | "unavailable";
};
function matchingSettings(input: unknown): MatchingSettings | undefined {
  try {
    if (!isRecord(input)) return undefined;
    const parsed = v.safeParse(optionsSchema, input);
    if (!parsed.success) return undefined;
    if ("context" in parsed.output) {
      const context = admitBitwardenUriMatchContext(parsed.output.context);
      return context
        ? {
            defaultMatch: context.defaultMatch,
            groups:
              context.equivalentDomains === "unavailable"
                ? "unavailable"
                : context.equivalentDomains.map((group) => [...group]),
          }
        : undefined;
    }
    const groups = equivalentGroups(parsed.output.domains);
    return groups ? { defaultMatch: parsed.output.defaultMatch ?? 0, groups } : undefined;
  } catch {
    return undefined;
  }
}

/** Retain the received sync domains with the effective default for later offline matching. */
export function createBitwardenUriMatchContext(
  domains: unknown,
  defaultMatch: UriMatchMode | "unavailable",
): BitwardenUriMatchContext {
  let groups: string[][] | undefined;
  try {
    groups = equivalentGroups(domains);
  } catch {
    groups = undefined;
  }
  const context: BitwardenUriMatchContext = {
    equivalentDomains: groups ?? "unavailable",
    defaultMatch,
  };
  // IDNA can lengthen an admitted raw name; never retain a context that cannot be readmitted.
  return (
    admitBitwardenUriMatchContext(context) ?? { equivalentDomains: "unavailable", defaultMatch }
  );
}

/** Strict structural admission of a retained context; hostnames must already be normalized. */
export function admitBitwardenUriMatchContext(
  input: unknown,
): BitwardenUriMatchContext | undefined {
  try {
    const parsed = v.safeParse(contextSchema, input);
    if (!parsed.success) return undefined;
    const { equivalentDomains, defaultMatch } = parsed.output;
    if (equivalentDomains === "unavailable") return { equivalentDomains, defaultMatch };
    let total = 0;
    for (const group of equivalentDomains) {
      total += group.length;
      if (total > maxDomainMembers) return undefined;
      if (group.some((value) => equivalentHostname(value) !== value)) return undefined;
    }
    return { equivalentDomains, defaultMatch };
  } catch {
    return undefined;
  }
}

type UriEvaluator = (uris: unknown) => BitwardenResult<UriMatchEvaluation>;
/**
 * Whether a Regex URI's pattern matches the page URL, as the pinned clients decide with
 * `new RegExp(pattern, "i").test(pageUrl)`, or `undefined` when it was not evaluated.
 * The caller runs patterns where a slow one cannot block it; without an answer the URI
 * is `regex-unevaluated`.
 */
export type RegexUriAnswer = (pattern: string) => boolean | undefined;
/** Precompute the target and its equivalent set once; each call evaluates one item's URIs. */
function createEvaluator(
  targetUrl: string,
  settings: MatchingSettings,
  regex?: RegexUriAnswer,
): UriEvaluator | undefined {
  const target = webUrl(targetUrl, false, maxTargetUrlLength);
  if (!target) return undefined;
  const targetDomain = domainKey(target);
  const equivalents = new Set<string>();
  if (targetDomain) {
    equivalents.add(targetDomain);
    // Deliberately direct membership only; overlapping groups do not create a transitive closure.
    if (settings.groups !== "unavailable")
      for (const group of settings.groups)
        if (group.includes(targetDomain)) for (const domain of group) equivalents.add(domain);
  }
  return (uris: unknown) => {
    try {
      if (!Array.isArray(uris) || uris.length > maxUris) return failure("invalid-uri-input");
      const matches: { uriIndex: number; match: 0 | 1 | 2 | 3 | 4 }[] = [];
      const unavailableUris: { uriIndex: number; reason: UriUnavailableReason }[] = [];
      uris.forEach((raw, uriIndex) => {
        const unavailable = (reason: (typeof unavailableUris)[number]["reason"]) =>
          unavailableUris.push({ uriIndex, reason });
        if (!isRecord(raw)) {
          unavailable("invalid-uri");
          return;
        }
        const parsed = v.safeParse(uriSchema, raw);
        if (!parsed.success) {
          unavailable("invalid-uri");
          return;
        }
        const match = parsed.output.match ?? settings.defaultMatch;
        // An unresolved default never falls back to Domain or another strategy.
        if (match === "unavailable") {
          unavailable("default-match-unavailable");
          return;
        }
        if (match === 5) return;
        if (match !== 0 && match !== 1 && match !== 2 && match !== 3 && match !== 4) {
          unavailable("unsupported-uri-match");
          return;
        }
        const stored = parsed.output.uri;
        if (!stored) {
          unavailable("invalid-uri");
          return;
        }
        // The pinned clients test the raw pattern against the raw page URL, with no scheme
        // or URL check of the pattern; one that does not compile matches nothing.
        if (match === 4) {
          const answer = regex?.(stored);
          if (answer === undefined) unavailable("regex-unevaluated");
          else if (answer) matches.push({ uriIndex, match });
          return;
        }
        const scheme = /^([a-z][a-z0-9+.-]*):/iu.exec(stored.trim())?.[1]?.toLowerCase();
        const bareHostname = /^([^/?#:@]+):[0-9]+(?:[/?#]|$)/u.exec(stored.trim())?.[1];
        const bareHostPort = bareHostname?.includes(".") === true;
        if (scheme && scheme !== "http" && scheme !== "https" && !bareHostPort) {
          unavailable("unsupported-uri-scheme");
          return;
        }
        const saved = webUrl(stored, true);
        if (!saved) {
          unavailable("invalid-uri");
          return;
        }
        let matched = false;
        switch (match) {
          case 0: {
            // Equivalent groups can widen Domain matches; never guess without the received groups.
            if (settings.groups === "unavailable") {
              unavailable("equivalent-domains-unavailable");
              return;
            }
            const savedDomain = domainKey(saved);
            matched = savedDomain !== undefined && equivalents.has(savedDomain);
            // Pinned client exception for user-authored Google scripts; other modes are explicit.
            if (savedDomain === "google.com" && target.host === "script.google.com")
              matched = false;
            break;
          }
          case 1:
            matched = saved.host === target.host;
            break;
          case 2:
            matched = targetUrl.startsWith(stored);
            break;
          case 3:
            matched = targetUrl === stored;
            break;
        }
        if (matched) matches.push({ uriIndex, match });
      });
      return {
        ok: true,
        data: {
          matched: matches.length > 0,
          targetOrigin: target.origin,
          matches,
          unavailableUris,
        },
      };
    } catch {
      return failure("invalid-uri-input");
    }
  };
}

/** Provider matching is a candidate signal. Account/origin/document/field policy still gates filling. */
export function matchBitwardenLoginUris(
  uris: unknown,
  targetUrl: string,
  options: UriMatchOptions = {},
): BitwardenResult<UriMatchEvaluation> {
  try {
    if (!Array.isArray(uris) || uris.length > maxUris || typeof targetUrl !== "string")
      return failure("invalid-uri-input");
    if (!webUrl(targetUrl, false, maxTargetUrlLength)) return failure("invalid-uri-input");
    const settings = matchingSettings(options);
    if (!settings) return failure("invalid-options");
    return createEvaluator(targetUrl, settings)?.(uris) ?? failure("invalid-uri-input");
  } catch {
    return failure("invalid-uri-input");
  }
}

/**
 * Admit retained context and the target once for many items from the same snapshot.
 * Regex URIs take their result from `regex`, and are `regex-unevaluated` without one.
 */
export function createBitwardenUriMatcher(
  targetUrl: unknown,
  context: unknown,
  regex?: RegexUriAnswer,
): BitwardenResult<{ targetOrigin: string; evaluate: UriEvaluator }> {
  try {
    if (typeof targetUrl !== "string") return failure("invalid-uri-input");
    const target = webUrl(targetUrl, false, maxTargetUrlLength);
    if (!target) return failure("invalid-uri-input");
    const settings = matchingSettings({ context });
    if (!settings) return failure("invalid-options");
    const evaluate = createEvaluator(targetUrl, settings, regex);
    return evaluate
      ? { ok: true, data: { targetOrigin: target.origin, evaluate } }
      : failure("invalid-uri-input");
  } catch {
    return failure("invalid-uri-input");
  }
}
