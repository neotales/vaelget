//! Cross-process delegation chain tracking and loop / nesting-depth guards.

use crate::{CoreError, Outcome};

/// Environment variable carrying the active delegation chain between processes.
pub const DELEGATION_CHAIN_ENV: &str = "VAELGET_DELEGATION_CHAIN";

/// Maximum number of active delegation hops before failing closed.
pub const MAX_DELEGATION_DEPTH: usize = 4;

/// Appends `hop` to the existing comma-separated delegation chain.
///
/// Rejects malformed hops and chains (empty, whitespace-only, oversized, or
/// containing control characters), repeated hops (delegation loops), and chains
/// already at [`MAX_DELEGATION_DEPTH`]. Returns the chain to propagate to the
/// child process through [`DELEGATION_CHAIN_ENV`].
pub fn next_delegation_chain(existing: Option<&str>, hop: &str) -> Outcome<String> {
    if hop.trim().is_empty()
        || hop.len() > 256
        || hop.contains(',')
        || hop.chars().any(char::is_control)
    {
        return Err(CoreError::InvalidIdentity("invalid delegation hop"));
    }

    match existing {
        Some(raw) if !raw.trim().is_empty() => {
            if raw.len() > 2048 || raw.chars().any(char::is_control) {
                return Err(CoreError::Installer(
                    "malformed delegation chain".to_owned(),
                ));
            }
            let hops: Vec<&str> = raw.split(',').collect();
            if hops.iter().any(|segment| segment.trim().is_empty()) {
                return Err(CoreError::Installer(
                    "malformed delegation chain: empty hop".to_owned(),
                ));
            }
            if hops.contains(&hop) {
                return Err(CoreError::Installer(format!(
                    "delegation loop detected: `{hop}` already active in delegation chain [{}]",
                    hops.join(" -> ")
                )));
            }
            if hops.len() >= MAX_DELEGATION_DEPTH {
                return Err(CoreError::Installer(format!(
                    "delegation nesting limit ({MAX_DELEGATION_DEPTH}) exceeded: [{} -> {hop}]",
                    hops.join(" -> ")
                )));
            }
            Ok(format!("{raw},{hop}"))
        }
        _ => Ok(hop.to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::{DELEGATION_CHAIN_ENV, MAX_DELEGATION_DEPTH, next_delegation_chain};
    use crate::CoreError;

    #[test]
    fn empty_chain_accepts_first_hop() {
        assert_eq!(DELEGATION_CHAIN_ENV, "VAELGET_DELEGATION_CHAIN");
        assert_eq!(next_delegation_chain(None, "vget:a/b").unwrap(), "vget:a/b");
        assert_eq!(
            next_delegation_chain(Some(""), "vget:a/b").unwrap(),
            "vget:a/b"
        );
        assert_eq!(
            next_delegation_chain(Some("   "), "vget:a/b").unwrap(),
            "vget:a/b"
        );
    }

    #[test]
    fn chains_multiple_hops_up_to_max_depth() {
        let mut chain: Option<String> = None;
        for index in 0..MAX_DELEGATION_DEPTH {
            let hop = format!("hop-{index}");
            let next = next_delegation_chain(chain.as_deref(), &hop).unwrap();
            chain = Some(next);
        }
        assert_eq!(chain.as_deref(), Some("hop-0,hop-1,hop-2,hop-3"));
        let err = next_delegation_chain(chain.as_deref(), "hop-4").unwrap_err();
        match err {
            CoreError::Installer(message) => {
                assert!(
                    message.contains("delegation nesting limit (4) exceeded"),
                    "{message}"
                );
                assert!(
                    message.contains("hop-0 -> hop-1 -> hop-2 -> hop-3 -> hop-4"),
                    "{message}"
                );
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn rejects_exact_cycle() {
        let err = next_delegation_chain(
            Some("vget:acme/tool->winget:tool"),
            "vget:acme/tool->winget:tool",
        )
        .unwrap_err();
        match err {
            CoreError::Installer(message) => {
                assert!(message.contains("delegation loop detected"), "{message}");
                assert!(
                    message.contains("already active in delegation chain"),
                    "{message}"
                );
                assert!(message.contains("vget:acme/tool->winget:tool"), "{message}");
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn rejects_malformed_hops_and_chains() {
        for bad_hop in ["", "   ", "a,b", "bad\nhop", "bad\x1bhop", &"x".repeat(257)] {
            assert!(
                next_delegation_chain(None, bad_hop).is_err(),
                "expected bad hop rejection: {bad_hop:?}"
            );
        }
        for bad_chain in [
            format!("{}{}", "a".repeat(2049), ",x"),
            "hop-1,hop-2\n".to_owned(),
            "hop-1,,hop-2".to_owned(),
            "hop-1, ,hop-2".to_owned(),
            ",hop-2".to_owned(),
            "hop-1,".to_owned(),
        ] {
            assert!(
                next_delegation_chain(Some(&bad_chain), "hop-3").is_err(),
                "expected bad chain rejection: {bad_chain:?}"
            );
        }
    }
}
