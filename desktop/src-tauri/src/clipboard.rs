use sha2::{Digest, Sha256};
pub(crate) struct CopiedSecret {
    digest: [u8; 32],
    deadline: u64,
}
impl CopiedSecret {
    pub(crate) fn new(value: &str, now: u64) -> Self {
        Self {
            digest: Sha256::digest(value.as_bytes()).into(),
            deadline: now.saturating_add(30),
        }
    }
    pub(crate) fn due(&self, now: u64) -> bool {
        now >= self.deadline
    }
    pub(crate) fn should_clear(&self, current: &str, now: u64) -> bool {
        self.due(now) && self.digest == <[u8; 32]>::from(Sha256::digest(current.as_bytes()))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cleanup_only_clears_unchanged_value_after_thirty_seconds() {
        let mut state = CopiedSecret::new("secret", 10);
        assert!(!state.should_clear("secret", 39));
        assert!(!state.should_clear("replacement", 40));
        state = CopiedSecret::new("secret", 10);
        assert!(state.should_clear("secret", 40));
    }
}
