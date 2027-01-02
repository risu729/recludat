//! The text of a `recludat` field, with which the owner releases an item to a
//! Worker, for example `<alias>+username+password+PIN+card=main`. The setting
//! `LOGIN_WORKERS` has the ID of the Worker for each alias.
use std::collections::BTreeMap;

use crate::text::trim;

/// The name of the field.
pub const MARK: &str = "recludat";

/// The names that stand for a value of the login itself.
pub const PARTS: [&str; 4] = ["username", "password", "totp", "passkey"];

/// What one Worker may get, by name. A name has the text that the field gives
/// it, or none if the item's own value counts. The order of the text is lost.
pub type Released<'a> = BTreeMap<&'a str, Option<&'a str>>;

/// The same rule as in `workers/login-workers.mjs`. The alias need not be listed
/// yet. An ID or the name of a part instead of an alias is a mistake.
fn is_alias(text: &str) -> bool {
    let hex = |b| matches!(b, b'0'..=b'9' | b'a'..=b'f');
    text.len() <= 32
        && text.starts_with(|c: char| c.is_ascii_lowercase())
        && text
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
        && !(text.len() == 32 && text.bytes().all(hex))
        && text != MARK
        && !PARTS.contains(&text)
}

fn part(text: &str) -> Option<(&str, Option<&str>)> {
    let (name, fixed) = match text.split_once('=') {
        Some((name, fixed)) => (trim(name), Some(trim(fixed))),
        None => (trim(text), None),
    };
    let wrong = name.is_empty()
        || name == MARK
        || fixed == Some("")
        || (fixed.is_some() && PARTS.contains(&name));
    (!wrong).then_some((name, fixed))
}

/// Every Worker that the text names, or nothing if any part of it is wrong.
pub fn parse(value: &str) -> Option<BTreeMap<&str, Released<'_>>> {
    let mut released = BTreeMap::new();
    for entry in value.split(',') {
        let (alias, rest) = entry.split_once('+')?;
        let alias = trim(alias);
        let mut names = Released::new();
        for text in rest.split('+') {
            let (name, fixed) = part(text)?;
            if names.insert(name, fixed).is_some() {
                return None;
            }
        }
        if !is_alias(alias) || released.insert(alias, names).is_some() {
            return None;
        }
    }
    Some(released)
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "one";
    const B: &str = "two-2";

    #[test]
    fn each_worker_gets_its_own_names() {
        let text = format!(" {A} + username+PIN + card = a=b ,{B}+passkey");
        let expected = BTreeMap::from([
            (
                A,
                Released::from([("username", None), ("PIN", None), ("card", Some("a=b"))]),
            ),
            (B, Released::from([("passkey", None)])),
        ]);
        assert_eq!(parse(&text), Some(expected));
    }

    #[test]
    fn any_mistake_makes_the_whole_text_wrong() {
        for text in [
            "".to_owned(),
            A.to_owned(),
            format!("{A}+"),
            format!("{A}++username"),
            format!("{A}+username,"),
            format!("{A}+username+username"),
            format!("{A}+card=a+card"),
            format!("{A}+username,{A}+password"),
            format!("{A}+recludat"),
            format!("{A}+recludat=a"),
            format!("{A}+card="),
            format!("{A}+card= "),
            format!("{A}+=a"),
            format!("{A}+password=a"),
            "a".repeat(33) + "+username",
            "abcdef01".repeat(4) + "+username",
            "1a+username".to_owned(),
            "-a+username".to_owned(),
            "a_b+username".to_owned(),
            "recludat+username".to_owned(),
            format!("{}+username", A.to_uppercase()),
            "username+password".to_owned(),
        ] {
            assert_eq!(parse(&text), None, "{text}");
        }
    }
}
