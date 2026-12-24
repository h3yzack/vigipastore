use std::sync::OnceLock;

const SOURCE: &str = include_str!("../wordlists/openwall-password-2011.lst");
const HEADER_LINES: usize = 11;
const MIN_LENGTH: usize = 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WeakPasswordReason {
    Common,
    VeryShort,
}

#[derive(Debug, Eq, PartialEq)]
pub struct WeakPasswordFinding {
    pub id: [u8; 16],
    pub title: String,
    pub reasons: Vec<WeakPasswordReason>,
}

fn common_passwords() -> &'static [&'static str] {
    static WORDS: OnceLock<Vec<&'static str>> = OnceLock::new();
    WORDS.get_or_init(|| {
        let mut words: Vec<_> = SOURCE
            .lines()
            .skip(HEADER_LINES)
            .filter(|entry| !entry.is_empty())
            .collect();
        words.push("password123");
        words.sort_unstable();
        words.dedup();
        words
    })
}

pub(crate) fn reasons(password: &str) -> impl Iterator<Item = WeakPasswordReason> {
    let common = !password.is_empty() && common_passwords().binary_search(&password).is_ok();
    let short = !password.is_empty() && password.chars().take(MIN_LENGTH).count() < MIN_LENGTH;
    [
        common.then_some(WeakPasswordReason::Common),
        short.then_some(WeakPasswordReason::VeryShort),
    ]
    .into_iter()
    .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    #[test]
    fn blocklist_preserves_the_pinned_source_and_skips_the_empty_entry() {
        assert_eq!(
            format!("{:x}", Sha256::digest(SOURCE.as_bytes())),
            "2dd79902220fa879a330d9246da147984b705087a52ad17de3803acfafe7badc"
        );
        assert_eq!(common_passwords().len(), 3546);
        assert!(common_passwords().binary_search(&"").is_err());
    }

    #[test]
    fn checks_are_exact_and_count_unicode_characters() {
        use WeakPasswordReason::{Common, VeryShort};
        for (saved, expected) in [
            ("password123", &[Common][..]),
            ("123456", &[Common, VeryShort]),
            ("Password123", &[]),
            (" password123", &[]),
            ("password123 ", &[]),
            ("甲乙丙丁戊己庚", &[VeryShort]),
            ("甲乙丙丁戊己庚辛", &[]),
            ("", &[]),
        ] {
            assert_eq!(reasons(saved).collect::<Vec<_>>(), expected);
        }
    }
}
