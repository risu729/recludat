//! Which saved addresses a client may read.
use url::Url;

use crate::text::is_space;

pub fn has_scheme(value: &str, prefix: &str) -> bool {
    value
        .trim_start()
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

/// Whether this is the address of an authenticator key.
pub fn is_otp(value: &str) -> bool {
    ["otpauth:", "otpauth-migration:", "steam:"]
        .iter()
        .any(|prefix| has_scheme(value, prefix))
}

/// The form of a URI that a client can read. A URI that a client cannot see
/// cannot be named. The MCP Worker checks an item read again, but not a search.
pub fn visible(raw: &str) -> Option<String> {
    let mut url = Url::parse(raw).ok()?;
    if is_otp(raw) || is_otp(url.as_str()) || url.host_str().is_none_or(str::is_empty) {
        return None;
    }
    if url.username().is_empty() && url.password().is_none_or(str::is_empty) {
        return Some(raw.to_owned());
    }
    url.set_username("").ok()?;
    url.set_password(None).ok()?;
    Some(url.into())
}

/// Whether a custom field's text may be shown. A URL with credentials may not,
/// even if it is malformed or has no scheme, nor one for an authenticator key.
pub fn is_plain(text: &str) -> bool {
    let text = text.trim_start_matches(|c: char| is_space(c) || c.is_control());
    let url = Url::parse(text).ok();
    if is_otp(text) || url.as_ref().is_some_and(|url| is_otp(url.as_str())) {
        return false;
    }
    match url {
        Some(url) if url.has_host() => {
            url.username().is_empty() && url.password().is_none_or(str::is_empty)
        }
        Some(_) => !names_user(text),
        None => !names_user(text) && !names_web_user(text),
    }
}

/// Whether userinfo follows the scheme of a website in a URL that does not
/// parse, for example because of its host. Parsers ignore tabs and newlines
/// there, and take a backslash, one slash or none for two.
fn names_web_user(text: &str) -> bool {
    let text: String = text
        .chars()
        .filter(|c| !matches!(c, '\t' | '\r' | '\n'))
        .collect();
    let Some((scheme, rest)) = text.split_once(':') else {
        return false;
    };
    ["http", "https", "ws", "wss", "ftp"]
        .iter()
        .any(|web| scheme.eq_ignore_ascii_case(web))
        && rest
            .trim_start_matches(['/', '\\'])
            .split(['/', '\\', '?', '#'])
            .next()
            .is_some_and(|authority| authority.contains('@'))
}

/// Whether an authority with userinfo follows an optional scheme.
fn names_user(text: &str) -> bool {
    let rest = match text.split_once("//") {
        Some(("", rest)) => rest,
        Some((scheme, rest)) if is_scheme(scheme) => rest,
        _ => return false,
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    authority.contains('@')
}

fn is_scheme(text: &str) -> bool {
    text.strip_suffix(':').is_some_and(|name| {
        name.starts_with(|c: char| c.is_ascii_alphabetic())
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'.' | b'-'))
    })
}

/// The host of a website's address.
pub fn host(uri: &str) -> Option<String> {
    let url = Url::parse(uri).ok()?;
    let host = matches!(url.scheme(), "http" | "https").then(|| url.host_str())?;
    host.map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_authenticator_keys() {
        for uri in [
            "otpauth://totp/a?secret=b",
            "  OTPAUTH:x",
            "otpauth-migration://offline?data=a",
            "Steam://abc",
        ] {
            assert!(is_otp(uri), "{uri}");
            assert_eq!(visible(uri), None, "{uri}");
        }
        // Parsing drops the tab and uncovers the scheme.
        assert_eq!(visible("otp\tauth://totp/a?secret=b"), None);
        assert!(!is_otp("https://example.com/otpauth:"));
        assert!(!is_otp("otpauthé"));
    }

    #[test]
    fn withholds_text_with_credentials() {
        for text in [
            "https://user:word@example.com/",
            " \u{1}https://user@example.com",
            "//user@example.com/a",
            "x+y://user@[bad",
            // The host is not valid, so the URL does not parse.
            "https://user@xn--a.test/",
            "https:/user@xn--a.test/",
            "https:user@xn--a.test/",
            "HTTPS:\\\\user@xn--a.test\\a",
            "ht\ttps:/us\ner@xn--a.test/",
            "\u{85}otpauth://totp/a",
            "steam://ABC",
        ] {
            assert!(!is_plain(text), "{text:?}");
        }
        for text in [
            "",
            "user@example.com",
            "https://example.com/@user",
            "//example.com/a@b",
            "see //user@example.com",
            "1x://user@example.com",
            "https://xn--a.test/@user",
            "https:\\\\xn--a.test\\a@b",
            "note: ask user@example.com",
        ] {
            assert!(is_plain(text), "{text:?}");
        }
    }

    #[test]
    fn names_the_host_of_a_website_only() {
        assert_eq!(
            host("HTTPS://A.example:8443/x").as_deref(),
            Some("a.example")
        );
        assert_eq!(host("https://[::1]/").as_deref(), Some("[::1]"));
        for other in ["ftp://a.example", "a.example", "androidapp://a.example"] {
            assert_eq!(host(other), None);
        }
    }

    #[test]
    fn strips_credentials_and_keeps_the_rest() {
        for (raw, shown) in [
            ("https://example.com", Some("https://example.com")),
            (
                "HTTPS://Example.com/a?b=c#d",
                Some("HTTPS://Example.com/a?b=c#d"),
            ),
            (
                "https://user:word@example.com/a?b=c",
                Some("https://example.com/a?b=c"),
            ),
            ("https://user@example.com", Some("https://example.com/")),
            ("example.com", None),
            ("mailto:user@example.com", None),
            ("", None),
        ] {
            assert_eq!(visible(raw).as_deref(), shown, "{raw}");
        }
    }
}
