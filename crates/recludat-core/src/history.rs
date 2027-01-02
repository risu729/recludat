//! Bitwarden's own history of earlier passwords and hidden values.

/// The number of entries that the official clients keep.
pub const ENTRIES: usize = 5;

/// How the official clients write an earlier hidden value.
pub fn entry(name: &str, value: &str) -> String {
    format!("{name}: {value}")
}

/// The name and the value of an entry. An old password is stored as it was, and
/// only the name of a present hidden field tells the two kinds apart. Any other
/// text counts as a whole.
pub fn split<'a, 'n>(text: &'a str, names: &[&'n str]) -> (Option<&'n str>, &'a str) {
    names
        .iter()
        .filter_map(|name| {
            let value = text.strip_prefix(name)?.strip_prefix(": ")?;
            Some((*name, value))
        })
        .max_by_key(|(name, _)| name.len())
        .map_or((None, text), |(name, value)| (Some(name), value))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_longest_present_name_wins() {
        let names = ["PIN", "PIN: old"];
        assert_eq!(split("PIN: 12", &names), (Some("PIN"), "12"));
        assert_eq!(split("PIN: old: 12", &names), (Some("PIN: old"), "12"));
        assert_eq!(split(&entry("PIN", "a: b"), &names), (Some("PIN"), "a: b"));
        for whole in ["Code: 12", "PIN 12", "PIN:12", ""] {
            assert_eq!(split(whole, &names), (None, whole));
        }
    }
}
