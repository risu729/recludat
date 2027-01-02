//! What a client may learn about a value that it cannot read.
use std::collections::HashSet;

use serde::Serialize;

/// Never add a part of the value, a fingerprint or a comparison with another
/// value.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Hidden {
    /// Null if there is a value that cannot be described, for example because
    /// an organization does not let this user see it.
    length: Option<usize>,
    characters: Option<Vec<&'static str>>,
}

impl Hidden {
    pub fn unknown() -> Self {
        Self {
            length: None,
            characters: None,
        }
    }

    /// A missing or empty value gives nothing.
    pub fn new(value: Option<&str>, permitted: bool) -> Option<Self> {
        let value = value.filter(|text| !text.is_empty())?;
        if !permitted {
            return Some(Self::unknown());
        }
        let used: HashSet<_> = value
            .chars()
            .map(|c| match c {
                'a'..='z' => "lowercase",
                'A'..='Z' => "uppercase",
                '0'..='9' => "digits",
                ' ' => "space",
                _ if c.is_ascii_punctuation() => "symbols",
                _ => "other",
            })
            .collect();
        // Always in the same order. The order in the value is not told.
        let mut characters = vec![
            "lowercase",
            "uppercase",
            "digits",
            "symbols",
            "space",
            "other",
        ];
        characters.retain(|kind| used.contains(kind));
        Some(Self {
            length: Some(value.chars().count()),
            characters: Some(characters),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn tells_length_and_kinds_only() {
        let told = |text| json!(Hidden::new(Some(text), true));
        assert_eq!(
            told("Zz 9!"),
            json!({"length": 5, "characters": ["lowercase", "uppercase", "digits", "symbols", "space"]})
        );
        // The same characters in another order give the same answer.
        assert_eq!(told("Zz 9!"), told("! 9zZ"));
        assert_eq!(told("鍵\n"), json!({"length": 2, "characters": ["other"]}));
    }

    #[test]
    fn nothing_for_no_value_and_no_detail_without_permission() {
        assert_eq!(Hidden::new(None, true), None);
        assert_eq!(Hidden::new(Some(""), false), None);
        assert_eq!(Hidden::new(Some("abc"), false), Some(Hidden::unknown()));
        assert_eq!(
            json!(Hidden::unknown()),
            json!({"length": null, "characters": null})
        );
    }
}
