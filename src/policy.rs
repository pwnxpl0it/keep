//! Access-control policy: which agent may read which secret.
//!
//! Note: agent identity is advisory on a single-user machine (see README threat model).
//! This enforces the *declared* scoping, which bounds blast radius of a misconfigured agent.

use crate::vault::Secret;

/// True if `agent` is permitted to read `secret`.
pub fn is_allowed(secret: &Secret, agent: &str) -> bool {
    secret
        .allowed_agents
        .iter()
        .any(|a| a == "*" || a == agent)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk(allowed: &[&str]) -> Secret {
        Secret {
            value: "x".into(),
            env: None,
            allowed_agents: allowed.iter().map(|s| s.to_string()).collect(),
            hosts: vec![],
            description: None,
            created: None,
            updated: None,
        }
    }

    #[test]
    fn wildcard_allows_anyone() {
        assert!(is_allowed(&mk(&["*"]), "claude"));
        assert!(is_allowed(&mk(&["*"]), "anything"));
    }

    #[test]
    fn named_agent_only() {
        let s = mk(&["claude", "ci-bot"]);
        assert!(is_allowed(&s, "claude"));
        assert!(is_allowed(&s, "ci-bot"));
        assert!(!is_allowed(&s, "intruder"));
    }

    #[test]
    fn empty_denies() {
        assert!(!is_allowed(&mk(&[]), "claude"));
    }
}
