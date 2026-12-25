// What a client may see of a stored URI or custom field. Vault applies these
// rules before it searches, and the MCP Worker before it answers. A field has
// either a `value` or, if that is withheld, `hidden` in its place.
function otpUri(text, url) {
  return (
    ["otpauth:", "otpauth-migration:", "steam:"].includes(url?.protocol) ||
    /^(?:otpauth(?:-migration)?|steam):/iu.test(text.replace(/^[\s\p{Cc}]+/u, ""))
  );
}

export function visibleField(field) {
  const { value } = field;
  if (typeof value !== "string") return true;
  const normalized = value.replace(/^[\s\p{Cc}]+/u, "");
  const url = URL.parse(normalized);
  if (otpUri(normalized, url) || url?.username || url?.password) return false;
  // A scheme-relative or malformed authority can contain credentials even
  // when it cannot be parsed as a standalone URL.
  return url !== null || !/^(?:[a-z][a-z0-9+.-]*:)?\/\/[^/?#]*@/iu.test(normalized);
}

// Name a field whose value is withheld. No part of its text is described,
// because only a URL with credentials gets here.
export function shownField(field) {
  if (visibleField(field)) return field;
  const { value: _withheld, ...rest } = field;
  return { ...rest, hidden: { length: null, characters: null } };
}

export function visibleUri(raw) {
  // WHATWG parsing normalizes scheme case and leading ASCII controls.
  // Omit opaque, invalid or OTP URIs. Strip userinfo without dropping
  // ordinary query parameters or fragments.
  const url = URL.parse(raw);
  if (!url?.hostname || otpUri(raw, url)) return [];
  if (!url.username && !url.password) return [raw];
  url.username = "";
  url.password = "";
  return [url.href];
}

export function domains(uris) {
  const hosts = new Set();
  for (const uri of uris) {
    if (!URL.canParse(uri)) continue;
    const url = new URL(uri);
    if (url.protocol === "https:" || url.protocol === "http:") hosts.add(url.hostname);
  }
  return [...hosts];
}
