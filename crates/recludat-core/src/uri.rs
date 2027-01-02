//! Which saved addresses a client may read.
use url::Url;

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

/// The form of a URI that a client can read. The MCP Worker applies the same
/// rules to its results. A URI that a client cannot see cannot be named.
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
