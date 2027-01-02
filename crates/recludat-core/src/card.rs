//! The parts of a card number that may leave Vault.
use serde::Serialize;

/// Never add the middle digits or a check result.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct CardNumber {
    first6: Option<String>,
    last4: String,
}

impl CardNumber {
    /// Six digits identify the network, and four tell cards apart. At least
    /// four digits stay withheld, so 12 or 13 digits give only the last four.
    /// Text that is not a whole card number gives nothing.
    pub fn new(number: &str) -> Option<Self> {
        let digits: String = number
            .trim()
            .chars()
            .filter(|c| !matches!(c, ' ' | '-'))
            .collect();
        if !(12..=19).contains(&digits.len()) || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let first6 = digits.get(..6).filter(|_| digits.len() >= 14);
        Some(Self {
            first6: first6.map(str::to_owned),
            last4: digits.get(digits.len() - 4..)?.to_owned(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_at_least_four_digits_back() {
        let parts = |number| CardNumber::new(number).map(|card| (card.first6, card.last4));
        let both = |first: &str, last: &str| Some((Some(first.into()), last.into()));
        assert_eq!(parts("4111 1111-1111 1234"), both("411111", "1234"));
        assert_eq!(parts("41111111111234"), both("411111", "1234"));
        assert_eq!(parts("4111111111234"), Some((None, "1234".into())));
        assert_eq!(parts("411111111234"), Some((None, "1234".into())));
    }

    #[test]
    fn other_text_gives_nothing() {
        for text in [
            "",
            "1234",
            "41111111123",
            "41111111111111111111",
            "4111x11111111234",
            "４１１１１１１１１１１１１２３４",
        ] {
            assert_eq!(CardNumber::new(text), None, "{text}");
        }
    }
}
