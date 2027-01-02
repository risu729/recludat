//! The text of a `kogane` field, with which the owner releases an item to a
//! Worker, for example `<Worker ID>+username+password+PIN+card=main`.
use std::collections::BTreeMap;

use crate::text::trim;

/// The name of the field.
pub const MARK: &str = "kogane";

/// The names that stand for a value of the login itself.
pub const PARTS: [&str; 4] = ["username", "password", "totp", "passkey"];

/// What one Worker may get, by name. A name has the text that the field gives
/// it, or none if the item's own value counts. The order of the text is lost.
pub type Released<'a> = BTreeMap<&'a str, Option<&'a str>>;

fn is_worker_id(text: &str) -> bool {
    text.len() == 32 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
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
        let (id, rest) = entry.split_once('+')?;
        let id = trim(id);
        let mut names = Released::new();
        for text in rest.split('+') {
            let (name, fixed) = part(text)?;
            if names.insert(name, fixed).is_some() {
                return None;
            }
        }
        if !is_worker_id(id) || released.insert(id, names).is_some() {
            return None;
        }
    }
    Some(released)
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "0123456789abcdef0123456789abcdef";
    const B: &str = "ffffffffffffffffffffffffffffffff";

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
            format!("{A}+kogane"),
            format!("{A}+kogane=a"),
            format!("{A}+card="),
            format!("{A}+card= "),
            format!("{A}+=a"),
            format!("{A}+password=a"),
            format!("{A}0+username"),
            format!("{}+username", A.to_uppercase()),
            "username+password".to_owned(),
        ] {
            assert_eq!(parse(&text), None, "{text}");
        }
    }
}
