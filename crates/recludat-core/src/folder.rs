//! Bitwarden's apps nest folders by name alone.

fn path(name: &str) -> &str {
    name.trim_matches('/')
}

/// Whether the apps show `name` below `parent`, such as `Work/Mail` below
/// `Work`. They ignore slashes at both ends.
pub fn is_below(name: &str, parent: &str) -> bool {
    path(name)
        .strip_prefix(path(parent))
        .is_some_and(|rest| rest.starts_with('/'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nests_by_name() {
        assert!(is_below("Work/Mail", "Work"));
        assert!(is_below("/Work/Mail/Old/", "Work/"));
        assert!(is_below("Work//Mail", "Work"));
        for other in ["Work", "Work/", "Workshop", "Home/Work/Mail", "work/Mail"] {
            assert!(!is_below(other, "Work"), "{other}");
        }
    }
}
