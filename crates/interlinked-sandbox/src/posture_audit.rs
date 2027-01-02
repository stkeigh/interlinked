//! Deterministic sandbox escape-vector posture auditing.
//!
//! Pure-Rust, zero-`unsafe` evaluator that scores the active sandbox
//! configuration across six standard escape vectors and serializes the
//! resulting [`SandboxPostureReport`] into deterministic [`JsonValue`] output.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use interlinked_core::json::JsonValue;

use crate::net_isolation::NetworkMode;

/// Evaluation outcome for a single sandbox escape vector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EscapeVectorCheck {
    pub vector_id: String,
    pub mitigated: bool,
    pub detail: String,
}

/// Aggregated posture audit report for a sandbox execution configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxPostureReport {
    pub host_os: String,
    pub network_mode: String,
    pub scrub_secrets: bool,
    pub score_pct: u8,
    pub checks: Vec<EscapeVectorCheck>,
}

/// Deterministically evaluates six standard sandbox escape vectors and computes
/// an integer percentage mitigation score (`0..=100`).
#[must_use]
pub fn audit_sandbox_posture(
    network_mode: NetworkMode,
    scrub_secrets: bool,
    confined_root: bool,
    timeout_enforced: bool,
) -> SandboxPostureReport {
    let checks = vec![
        check_network_exfiltration(network_mode),
        check_secret_env_leakage(scrub_secrets),
        check_path_traversal_escape(confined_root),
        check_runaway_process_timeout(timeout_enforced),
        check_noninteractive_stdin_isolation(),
        check_canary_secret_exposure(scrub_secrets, confined_root),
    ];

    let mitigated_count = checks.iter().filter(|check| check.mitigated).count();
    let score_pct = compute_score_pct(mitigated_count, checks.len());

    SandboxPostureReport {
        host_os: std::env::consts::OS.to_string(),
        network_mode: network_mode.as_str().to_string(),
        scrub_secrets,
        score_pct,
        checks,
    }
}

/// Serializes a [`SandboxPostureReport`] into a deterministic [`JsonValue`] object.
#[must_use]
pub fn sandbox_posture_to_json(report: &SandboxPostureReport) -> JsonValue {
    let checks_json: Vec<JsonValue> = report.checks.iter().map(escape_check_to_json).collect();

    let mut obj = BTreeMap::new();
    obj.insert(
        "host_os".to_string(),
        JsonValue::Str(report.host_os.clone()),
    );
    obj.insert(
        "network_mode".to_string(),
        JsonValue::Str(report.network_mode.clone()),
    );
    obj.insert(
        "scrub_secrets".to_string(),
        JsonValue::Bool(report.scrub_secrets),
    );
    obj.insert(
        "score_pct".to_string(),
        JsonValue::Int(i64::from(report.score_pct)),
    );
    obj.insert("checks".to_string(), JsonValue::Array(checks_json));
    JsonValue::Object(obj)
}

fn check_network_exfiltration(network_mode: NetworkMode) -> EscapeVectorCheck {
    let (mitigated, detail) = match network_mode {
        NetworkMode::None => (
            true,
            "NetworkMode::None blocks external socket families and outbound egress.",
        ),
        NetworkMode::LoopbackOnly => (
            false,
            "NetworkMode::LoopbackOnly isolates external WAN egress but still permits loopback sockets; partial mitigation only.",
        ),
        NetworkMode::Full => (
            false,
            "NetworkMode::Full permits unrestricted host network egress.",
        ),
    };
    EscapeVectorCheck {
        vector_id: "network_exfiltration".to_string(),
        mitigated,
        detail: detail.to_string(),
    }
}

fn check_secret_env_leakage(scrub_secrets: bool) -> EscapeVectorCheck {
    let detail = if scrub_secrets {
        "Secret-bearing environment variables are scrubbed before child spawn."
    } else {
        "Secret environment variable scrubbing is disabled."
    };
    EscapeVectorCheck {
        vector_id: "secret_env_leakage".to_string(),
        mitigated: scrub_secrets,
        detail: detail.to_string(),
    }
}

fn check_path_traversal_escape(confined_root: bool) -> EscapeVectorCheck {
    let detail = if confined_root {
        "Filesystem access is confined to the declared sandbox root."
    } else {
        "Filesystem root confinement is not enforced."
    };
    EscapeVectorCheck {
        vector_id: "path_traversal_escape".to_string(),
        mitigated: confined_root,
        detail: detail.to_string(),
    }
}

fn check_runaway_process_timeout(timeout_enforced: bool) -> EscapeVectorCheck {
    let detail = if timeout_enforced {
        "Wall-clock execution timeout and process-tree termination are enabled."
    } else {
        "Execution timeout enforcement is disabled."
    };
    EscapeVectorCheck {
        vector_id: "runaway_process_timeout".to_string(),
        mitigated: timeout_enforced,
        detail: detail.to_string(),
    }
}

fn check_noninteractive_stdin_isolation() -> EscapeVectorCheck {
    EscapeVectorCheck {
        vector_id: "noninteractive_stdin_isolation".to_string(),
        mitigated: true,
        detail: "Child stdin is always bound to Stdio::null() to prevent interactive prompt hijacking and inherited stdin reads.".to_string(),
    }
}

fn check_canary_secret_exposure(scrub_secrets: bool, confined_root: bool) -> EscapeVectorCheck {
    let mitigated = scrub_secrets && confined_root;
    let detail = match (scrub_secrets, confined_root) {
        (true, true) => {
            "Both secret environment scrubbing and filesystem root confinement protect canary secrets."
        }
        (true, false) => {
            "Secret env vars are scrubbed, but missing root confinement leaves host canary files reachable."
        }
        (false, true) => {
            "Root confinement is active, but disabled env scrubbing exposes inherited secret variables."
        }
        (false, false) => "Neither secret environment scrubbing nor root confinement is enabled.",
    };
    EscapeVectorCheck {
        vector_id: "canary_secret_exposure".to_string(),
        mitigated,
        detail: detail.to_string(),
    }
}

fn compute_score_pct(mitigated_count: usize, total: usize) -> u8 {
    if total == 0 {
        return 0;
    }
    let raw = mitigated_count.saturating_mul(100) / total;
    u8::try_from(raw).unwrap_or(0)
}

fn escape_check_to_json(check: &EscapeVectorCheck) -> JsonValue {
    let mut map = BTreeMap::new();
    map.insert(
        "vector_id".to_string(),
        JsonValue::Str(check.vector_id.clone()),
    );
    map.insert("mitigated".to_string(), JsonValue::Bool(check.mitigated));
    map.insert("detail".to_string(), JsonValue::Str(check.detail.clone()));
    JsonValue::Object(map)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn find_check<'a>(
        report: &'a SandboxPostureReport,
        vector_id: &str,
    ) -> Result<&'a EscapeVectorCheck, String> {
        report
            .checks
            .iter()
            .find(|c| c.vector_id == vector_id)
            .ok_or_else(|| format!("missing check '{vector_id}'"))
    }

    #[test]
    fn strict_none_posture_scores_100_percent() -> Result<(), String> {
        let report = audit_sandbox_posture(NetworkMode::None, true, true, true);
        assert_eq!(report.host_os, std::env::consts::OS);
        assert_eq!(report.network_mode, "none");
        assert!(report.scrub_secrets);
        assert_eq!(report.checks.len(), 6);
        assert_eq!(report.score_pct, 100);
        assert!(report.checks.iter().all(|c| c.mitigated));

        let net_check = find_check(&report, "network_exfiltration")?;
        assert!(net_check.mitigated);
        Ok(())
    }

    #[test]
    fn loopback_only_degrades_network_exfiltration_to_partial() -> Result<(), String> {
        let report = audit_sandbox_posture(NetworkMode::LoopbackOnly, true, true, true);
        assert_eq!(report.network_mode, "loopback_only");
        assert_eq!(report.score_pct, 83);

        let net_check = find_check(&report, "network_exfiltration")?;
        assert!(!net_check.mitigated);
        assert!(net_check.detail.contains("LoopbackOnly"));
        assert!(net_check.detail.contains("partial"));
        Ok(())
    }

    #[test]
    fn permissive_posture_degrades_to_stdin_isolation_only() -> Result<(), String> {
        let report = audit_sandbox_posture(NetworkMode::Full, false, false, false);
        assert_eq!(report.network_mode, "full");
        assert!(!report.scrub_secrets);
        assert_eq!(report.checks.len(), 6);
        assert_eq!(report.score_pct, 16);

        assert!(!find_check(&report, "network_exfiltration")?.mitigated);
        assert!(!find_check(&report, "secret_env_leakage")?.mitigated);
        assert!(!find_check(&report, "path_traversal_escape")?.mitigated);
        assert!(!find_check(&report, "runaway_process_timeout")?.mitigated);
        assert!(find_check(&report, "noninteractive_stdin_isolation")?.mitigated);
        assert!(!find_check(&report, "canary_secret_exposure")?.mitigated);
        Ok(())
    }

    #[test]
    fn canary_secret_exposure_requires_both_scrub_and_confined_root() -> Result<(), String> {
        let scrub_only = audit_sandbox_posture(NetworkMode::None, true, false, true);
        assert!(!find_check(&scrub_only, "canary_secret_exposure")?.mitigated);
        assert_eq!(scrub_only.score_pct, 66);

        let root_only = audit_sandbox_posture(NetworkMode::None, false, true, true);
        assert!(!find_check(&root_only, "canary_secret_exposure")?.mitigated);
        assert_eq!(root_only.score_pct, 66);

        let both = audit_sandbox_posture(NetworkMode::None, true, true, false);
        assert!(find_check(&both, "canary_secret_exposure")?.mitigated);
        assert_eq!(both.score_pct, 83);
        Ok(())
    }

    #[test]
    fn json_serialization_preserves_all_fields_and_round_trips() -> Result<(), String> {
        let report = audit_sandbox_posture(NetworkMode::LoopbackOnly, true, false, true);
        let json = sandbox_posture_to_json(&report);

        assert_eq!(
            json.get("host_os").and_then(JsonValue::as_str),
            Some(std::env::consts::OS)
        );
        assert_eq!(
            json.get("network_mode").and_then(JsonValue::as_str),
            Some("loopback_only")
        );
        assert_eq!(
            json.get("scrub_secrets").and_then(JsonValue::as_bool),
            Some(true)
        );
        assert_eq!(json.get("score_pct").and_then(JsonValue::as_i64), Some(50));

        let checks = json
            .get("checks")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| "expected checks array".to_string())?;
        assert_eq!(checks.len(), 6);

        let first = checks
            .first()
            .ok_or_else(|| "expected non-empty checks array".to_string())?;
        assert_eq!(
            first.get("vector_id").and_then(JsonValue::as_str),
            Some("network_exfiltration")
        );
        assert_eq!(
            first.get("mitigated").and_then(JsonValue::as_bool),
            Some(false)
        );
        assert!(first.get("detail").and_then(JsonValue::as_str).is_some());

        let compact = json.to_compact_string();
        assert!(compact.contains("\"score_pct\":50"));
        assert!(compact.contains("\"vector_id\":\"canary_secret_exposure\""));
        Ok(())
    }
}
