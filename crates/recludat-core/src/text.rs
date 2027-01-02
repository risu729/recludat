//! Text rules that several modules share.
use std::{fmt::Display, str::FromStr};

/// The characters that JavaScript's `trim` and `\s` take for a space. Unicode's
/// own list has U+0085 in addition and lacks U+FEFF.
pub fn is_space(c: char) -> bool {
    c == '\u{feff}' || (c.is_whitespace() && c != '\u{85}')
}

pub fn trim(text: &str) -> &str {
    text.trim_matches(is_space)
}

/// At least one character, and only those of Base32 in either case.
pub fn is_base32(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_alphabetic() || matches!(b, b'2'..=b'7'))
}

/// A value from exactly the text that it is written as. Other spellings that
/// the type would also read, such as `+1` or `01` for a number, give nothing.
pub fn exact<T: FromStr + Display>(text: &str) -> Option<T> {
    text.parse()
        .ok()
        .filter(|value: &T| value.to_string() == text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spaces_are_those_of_javascript() {
        assert_eq!(trim("\u{feff}\t\u{3000} a b\u{a0}\r\n\u{2028}"), "a b");
        assert_eq!(trim("\u{85}a\u{85}"), "\u{85}a\u{85}");
        // Zero-width characters are no spaces in either list.
        assert_eq!(trim("\u{200b}a"), "\u{200b}a");
    }

    #[test]
    fn only_the_usual_form_of_a_value() {
        assert_eq!(exact::<u16>("10"), Some(10));
        for other in ["", "+1", "01", "-0", " 1", "65536", "1.0"] {
            assert_eq!(exact::<u16>(other), None, "{other}");
        }
    }
}
