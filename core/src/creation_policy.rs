//! Versioned creation policy shared with release metadata. Existing vaults use
//! their authenticated header parameters, never this new-vault policy.
use crate::{Error, KdfParams, Result};
use serde_json::Value;
use std::collections::BTreeSet;

const POLICY: &str = include_str!("../creation-profile.json");

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CreationProfile {
    pub id: String,
    pub params: KdfParams,
}

/// The target is a distribution identifier, not a user-controlled tuning knob.
/// Unapproved targets return None; invalid embedded policy fails closed.
pub fn creation_profile(target: &str) -> Result<Option<CreationProfile>> {
    parse_policy(POLICY, target)
}

fn parse_policy(text: &str, target: &str) -> Result<Option<CreationProfile>> {
    let data: Value = serde_json::from_str(text).map_err(|_| Error::InvalidFormat)?;
    if data["schema"] != 1 || data["algorithm"] != "argon2id-v1.3" {
        return Err(Error::UnsupportedFormat);
    }
    let id = data["id"].as_str().ok_or(Error::InvalidFormat)?;
    if id.is_empty()
        || id.len() > 64
        || !id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(Error::InvalidFormat);
    }
    let integer = |key: &str| -> Result<u32> {
        data["params"][key]
            .as_u64()
            .and_then(|value| u32::try_from(value).ok())
            .ok_or(Error::InvalidFormat)
    };
    let params = KdfParams {
        memory_kib: integer("memory_kib")?,
        iterations: integer("iterations")?,
        parallelism: integer("parallelism")?,
    };
    params.validate()?;
    if params.parallelism != 1 {
        return Err(Error::InvalidFormat);
    }
    let targets = data["enabled_targets"]
        .as_array()
        .ok_or(Error::InvalidFormat)?;
    let mut seen = BTreeSet::new();
    for value in targets {
        let value = value.as_str().ok_or(Error::InvalidFormat)?;
        if !matches!(value, "macos-arm64" | "windows-x64" | "android-arm64") || !seen.insert(value)
        {
            return Err(Error::InvalidFormat);
        }
    }
    match data["status"].as_str() {
        Some("disabled") => return Ok(None),
        Some("approved-experimental") => {}
        _ => return Err(Error::InvalidFormat),
    }
    Ok(seen.contains(target).then(|| CreationProfile {
        id: id.to_owned(),
        params,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_or_unapproved_policy_never_enables_creation() {
        let original: serde_json::Value = serde_json::from_str(POLICY).unwrap();
        for (key, value) in [
            ("schema", serde_json::json!(2)),
            ("algorithm", serde_json::json!("argon2i")),
            ("status", serde_json::json!("pending")),
            ("id", serde_json::json!("")),
            (
                "enabled_targets",
                serde_json::json!(["macos-arm64", "macos-arm64"]),
            ),
            (
                "params",
                serde_json::json!({"memory_kib": 999999, "iterations": 5, "parallelism": 1}),
            ),
            (
                "params",
                serde_json::json!({"memory_kib": 262144, "iterations": 5, "parallelism": 2}),
            ),
        ] {
            let mut changed = original.clone();
            changed[key] = value;
            assert!(parse_policy(&changed.to_string(), "macos-arm64").is_err());
        }
        let mut disabled = original;
        disabled["status"] = serde_json::json!("disabled");
        assert!(parse_policy(&disabled.to_string(), "macos-arm64")
            .unwrap()
            .is_none());
    }
}
