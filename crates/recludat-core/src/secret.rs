//! Generated passwords and hidden values.
use rand::{
    CryptoRng,
    seq::{IndexedRandom, SliceRandom},
};
use serde::Deserialize;

use crate::error::Denied;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Policy {
    length: u8,
    uppercase: bool,
    lowercase: bool,
    digits: bool,
    symbols: bool,
}

impl Policy {
    /// Use the characters of Bitwarden's own generator. The SDK's generator
    /// would add a parser and its terminal output.
    pub fn generate(&self, rng: &mut impl CryptoRng) -> Result<String, Denied> {
        let classes: Vec<&[u8]> = [
            (self.uppercase, &b"ABCDEFGHIJKLMNOPQRSTUVWXYZ"[..]),
            (self.lowercase, b"abcdefghijklmnopqrstuvwxyz"),
            (self.digits, b"0123456789"),
            (self.symbols, b"!@#$%^&*"),
        ]
        .into_iter()
        .filter_map(|(enabled, class)| enabled.then_some(class))
        .collect();
        let length = usize::from(self.length);
        // The private host asks for at least 8 characters in a login's password.
        if !(4..=128).contains(&length) || classes.is_empty() {
            return Err(Denied);
        }
        let all = classes.concat();
        // One of each class, then any of them, in an order that shows neither.
        let mut password: Vec<u8> = classes
            .into_iter()
            .chain(std::iter::repeat(&all[..]))
            .take(length)
            .filter_map(|class| class.choose(rng).copied())
            .collect();
        password.shuffle(rng);
        String::from_utf8(password).map_err(|_| Denied)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{SeedableRng, rngs::StdRng};

    fn policy(length: u8, classes: [bool; 4]) -> Policy {
        let [uppercase, lowercase, digits, symbols] = classes;
        Policy {
            length,
            uppercase,
            lowercase,
            digits,
            symbols,
        }
    }

    #[test]
    fn has_the_length_and_every_class_that_was_asked_for() {
        let mut rng = StdRng::seed_from_u64(1);
        let kinds: [fn(char) -> bool; 4] = [
            |c| c.is_ascii_uppercase(),
            |c| c.is_ascii_lowercase(),
            |c| c.is_ascii_digit(),
            |c| "!@#$%^&*".contains(c),
        ];
        for choice in 1..16_u8 {
            let classes = [1, 2, 4, 8].map(|bit| choice & bit != 0);
            for length in [4, 5, 20, 128] {
                let text = policy(length, classes).generate(&mut rng);
                let text = text.unwrap_or_default();
                assert_eq!(text.len(), usize::from(length));
                for (wanted, kind) in classes.into_iter().zip(kinds) {
                    assert_eq!(text.chars().any(kind), wanted, "{text}");
                }
            }
        }
    }

    #[test]
    fn the_order_does_not_show_the_classes() {
        let mut rng = StdRng::seed_from_u64(1);
        let policy = policy(8, [true, false, true, false]);
        let first = (0..50).filter_map(|_| policy.generate(&mut rng).ok()?.chars().next());
        let digits = first.filter(char::is_ascii_digit).count();
        assert!((1..50).contains(&digits));
    }

    #[test]
    fn refuses_an_unusable_policy() {
        let mut rng = StdRng::seed_from_u64(1);
        for (length, classes) in [(3, [true; 4]), (129, [true; 4]), (20, [false; 4])] {
            assert_eq!(policy(length, classes).generate(&mut rng), Err(Denied));
        }
    }
}
