//! Which text is a key for one-time codes. `isTotpSeed` in packages/provider
//! has the same rules for the local vault of Pateat, and seeds.json holds the
//! cases that both are tested with.
use url::Url;

use crate::text::{is_base32, trim};

/// The fewest Base32 characters of a bare or `steam://` key: 80 bits, the
/// minimum of RFC 4226.
const SHORTEST: usize = 16;

fn strip_prefix<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let (head, rest) = text.split_at_checked(prefix.len())?;
    head.eq_ignore_ascii_case(prefix).then_some(rest)
}

/// Letters and digits of Base32 in either case, with any padding at the end.
fn is_key(text: &str) -> bool {
    is_base32(text.trim_end_matches('='))
}

/// The groups of a bare key: one of any length, or groups of four with one
/// space between them, of which the last may be shorter.
fn is_grouped(body: &str) -> bool {
    let mut groups = body.rsplit(' ');
    let last = groups.next().unwrap_or_default();
    let mut others = groups.peekable();
    is_base32(last)
        && (others.peek().is_none() || last.len() <= 4)
        && others.all(|group| group.len() == 4 && is_base32(group))
}

/// A digit is required, because words and passphrases have none. That leaves
/// out 3.6% of random keys with 16 characters and 0.13% of those with 32.
fn is_bare_key(key: &str) -> bool {
    let body = key.trim_end_matches('=');
    let count = |kind: fn(&u8) -> bool| body.bytes().filter(kind).count();
    let upper = count(u8::is_ascii_uppercase);
    let lower = count(u8::is_ascii_lowercase);
    let digits = count(u8::is_ascii_digit);
    key.len() - body.len() <= 6
        && is_grouped(body)
        && upper + lower + digits >= SHORTEST
        && digits > 0
        && (upper == 0) != (lower == 0)
}

/// Whether a stored value is shaped like a key for one-time codes, so that it
/// is used only for codes and never shown. The SDK makes a code from almost any
/// text, so this is stricter. Without the space around it the value has at most
/// 8192 characters and is one of:
///
/// - an `otpauth://totp/` or `otpauth://hotp/` URI whose last `secret` is a
///   Base32 key, also with spaces in it
/// - `steam://` and a Base32 key of at least 16 characters
/// - a bare Base32 key of at least 16 characters in one case, with a digit and
///   at most six `=`, either unbroken or in groups of four
pub fn is_seed(value: &str) -> bool {
    let key = trim(value);
    if key.encode_utf16().nth(8192).is_some() {
        return false;
    }
    if ["otpauth://totp/", "otpauth://hotp/"]
        .iter()
        .any(|prefix| strip_prefix(key, prefix).is_some())
    {
        return Url::parse(key).is_ok_and(|uri| {
            let secrets = uri.query_pairs().filter(|(name, _)| name == "secret");
            secrets
                .last()
                .is_some_and(|(_, secret)| is_key(&secret.replace(' ', "")))
        });
    }
    if let Some(steam) = strip_prefix(key, "steam://") {
        return is_key(steam) && steam.trim_end_matches('=').len() >= SHORTEST;
    }
    is_bare_key(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Deserialize)]
    struct Cases {
        seeds: Vec<String>,
        others: Vec<String>,
    }

    #[test]
    fn agrees_with_the_shared_cases() -> Result<(), serde_json::Error> {
        let Cases { seeds, others } = serde_json::from_str(include_str!("seeds.json"))?;
        assert!(!seeds.is_empty() && !others.is_empty());
        for value in seeds {
            assert!(is_seed(&value), "{value}");
        }
        for value in others {
            assert!(!is_seed(&value), "{value}");
        }
        Ok(())
    }

    #[test]
    fn has_a_length_limit() {
        let key = |length: usize| format!(" {} ", "A2".repeat(length / 2));
        assert!(is_seed(&key(8192)));
        assert!(!is_seed(&key(8194)));
        // The limit counts like JavaScript, two for each of these.
        let uri = |count| {
            let label = "😀".repeat(count);
            format!("otpauth://totp/{label}?secret=a")
        };
        assert!(is_seed(&uri(4080)));
        assert!(!is_seed(&uri(4095)));
    }
}
