//! Ring-1 Sans-I/O shadow policy diff simulator.
//!
//! Compares two [`RepoConfig`] policies across a batch of shell command cases
//! using [`evaluate_command`] without executing commands or performing I/O.
//!
//! ## Deny-precedence semantics
//! `deny_precedence_preserved` verifies that no command evaluated as
//! [`Decision::Deny`] under `baseline` became [`Decision::Allow`] or
//! [`Decision::Ask`] under `candidate`. Hard-deny guards (homographs,
//! destructive patterns, hard-deny shell AST hazards, and hard-deny command
//! guard violations) remain `Deny` across all `RepoConfig` profiles, whereas
//! removing an explicit entry from `cfg.deny` downgrades a baseline `Deny` and
//! sets `deny_precedence_preserved` to `false`.

use std::collections::BTreeMap;

use interlinked_core::config::RepoConfig;
use interlinked_core::json::JsonValue;

use crate::{Decision, evaluate_command};

/// Classification of the verdict shift from a baseline policy to a candidate policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyDeltaKind {
    Unchanged,
    NewlyDenied,
    NewlyAllowed,
    EscalatedToAsk,
    RelaxedFromAsk,
}

impl PolicyDeltaKind {
    /// Returns the canonical kebab-case label for this delta classification.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unchanged => "unchanged",
            Self::NewlyDenied => "newly-denied",
            Self::NewlyAllowed => "newly-allowed",
            Self::EscalatedToAsk => "escalated-to-ask",
            Self::RelaxedFromAsk => "relaxed-from-ask",
        }
    }
}

/// Labeled shell command probe evaluated under both baseline and candidate policies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicySimCase {
    pub label: String,
    pub command: String,
}

/// Per-case verdict comparison between baseline and candidate policies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicySimDiffEntry {
    pub label: String,
    pub command: String,
    pub baseline: String,
    pub candidate: String,
    pub delta: PolicyDeltaKind,
}

/// Aggregated shadow-evaluation report comparing `candidate` against `baseline`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyShadowReport {
    pub total_cases: usize,
    pub unchanged: usize,
    pub newly_denied: usize,
    pub newly_allowed: usize,
    pub escalated_to_ask: usize,
    pub relaxed_from_ask: usize,
    /// `true` iff no baseline [`Decision::Deny`] verdict became `Allow` or `Ask` on `candidate`.
    pub deny_precedence_preserved: bool,
    pub entries: Vec<PolicySimDiffEntry>,
}

/// Classifies the transition from `baseline` to `candidate`.
///
/// Transition mapping:
/// - equal verdicts -> [`PolicyDeltaKind::Unchanged`]
/// - `Allow | Ask -> Deny` -> [`PolicyDeltaKind::NewlyDenied`]
/// - `Deny -> Allow` -> [`PolicyDeltaKind::NewlyAllowed`]
/// - `Allow -> Ask` -> [`PolicyDeltaKind::EscalatedToAsk`]
/// - `Ask -> Allow` or `Deny -> Ask` -> [`PolicyDeltaKind::RelaxedFromAsk`]
#[must_use]
const fn classify_delta(baseline: Decision, candidate: Decision) -> PolicyDeltaKind {
    match (baseline, candidate) {
        (Decision::Allow, Decision::Allow)
        | (Decision::Ask, Decision::Ask)
        | (Decision::Deny, Decision::Deny) => PolicyDeltaKind::Unchanged,
        (Decision::Allow | Decision::Ask, Decision::Deny) => PolicyDeltaKind::NewlyDenied,
        (Decision::Deny, Decision::Allow) => PolicyDeltaKind::NewlyAllowed,
        (Decision::Allow, Decision::Ask) => PolicyDeltaKind::EscalatedToAsk,
        (Decision::Ask, Decision::Allow) | (Decision::Deny, Decision::Ask) => {
            PolicyDeltaKind::RelaxedFromAsk
        }
    }
}

/// Evaluates every case in `cases` against both `baseline` and `candidate` policies
/// and returns a structured shadow-diff report.
#[must_use]
pub fn simulate_policy_shadow_diff(
    baseline: &RepoConfig,
    candidate: &RepoConfig,
    cases: &[PolicySimCase],
) -> PolicyShadowReport {
    let mut report = PolicyShadowReport {
        total_cases: cases.len(),
        unchanged: 0,
        newly_denied: 0,
        newly_allowed: 0,
        escalated_to_ask: 0,
        relaxed_from_ask: 0,
        deny_precedence_preserved: true,
        entries: Vec::with_capacity(cases.len()),
    };

    for case in cases {
        let base_decision = evaluate_command(baseline, &case.command).decision;
        let cand_decision = evaluate_command(candidate, &case.command).decision;
        let delta = classify_delta(base_decision, cand_decision);

        if base_decision == Decision::Deny && cand_decision != Decision::Deny {
            report.deny_precedence_preserved = false;
        }
        record_delta(&mut report, delta);

        report.entries.push(PolicySimDiffEntry {
            label: case.label.clone(),
            command: case.command.clone(),
            baseline: base_decision.as_str().to_string(),
            candidate: cand_decision.as_str().to_string(),
            delta,
        });
    }

    report
}

fn record_delta(report: &mut PolicyShadowReport, delta: PolicyDeltaKind) {
    match delta {
        PolicyDeltaKind::Unchanged => report.unchanged += 1,
        PolicyDeltaKind::NewlyDenied => report.newly_denied += 1,
        PolicyDeltaKind::NewlyAllowed => report.newly_allowed += 1,
        PolicyDeltaKind::EscalatedToAsk => report.escalated_to_ask += 1,
        PolicyDeltaKind::RelaxedFromAsk => report.relaxed_from_ask += 1,
    }
}

fn usize_to_json_int(value: usize) -> JsonValue {
    JsonValue::Int(i64::try_from(value).unwrap_or(i64::MAX))
}

fn entry_to_json(entry: &PolicySimDiffEntry) -> JsonValue {
    let mut map = BTreeMap::new();
    map.insert("label".to_string(), JsonValue::Str(entry.label.clone()));
    map.insert("command".to_string(), JsonValue::Str(entry.command.clone()));
    map.insert(
        "baseline".to_string(),
        JsonValue::Str(entry.baseline.clone()),
    );
    map.insert(
        "candidate".to_string(),
        JsonValue::Str(entry.candidate.clone()),
    );
    map.insert(
        "delta".to_string(),
        JsonValue::Str(entry.delta.as_str().to_string()),
    );
    JsonValue::Object(map)
}

/// Serializes a [`PolicyShadowReport`] into a deterministic camelCase [`JsonValue`] object.
#[must_use]
pub fn policy_shadow_report_to_json(report: &PolicyShadowReport) -> JsonValue {
    let mut map = BTreeMap::new();
    map.insert(
        "totalCases".to_string(),
        usize_to_json_int(report.total_cases),
    );
    map.insert("unchanged".to_string(), usize_to_json_int(report.unchanged));
    map.insert(
        "newlyDenied".to_string(),
        usize_to_json_int(report.newly_denied),
    );
    map.insert(
        "newlyAllowed".to_string(),
        usize_to_json_int(report.newly_allowed),
    );
    map.insert(
        "escalatedToAsk".to_string(),
        usize_to_json_int(report.escalated_to_ask),
    );
    map.insert(
        "relaxedFromAsk".to_string(),
        usize_to_json_int(report.relaxed_from_ask),
    );
    map.insert(
        "denyPrecedencePreserved".to_string(),
        JsonValue::Bool(report.deny_precedence_preserved),
    );
    map.insert(
        "entries".to_string(),
        JsonValue::Array(report.entries.iter().map(entry_to_json).collect()),
    );
    JsonValue::Object(map)
}

fn escape_md_cell(text: &str) -> String {
    text.replace('|', "\\|").replace(['\r', '\n'], " ")
}

/// Renders a [`PolicyShadowReport`] as a concise Markdown summary and diff table.
#[must_use]
pub fn policy_shadow_report_to_markdown(report: &PolicyShadowReport) -> String {
    let mut out = String::from("# Policy Shadow Diff Report\n\n");
    out.push_str(&format!("- Total cases: {}\n", report.total_cases));
    out.push_str(&format!("- Unchanged: {}\n", report.unchanged));
    out.push_str(&format!("- Newly denied: {}\n", report.newly_denied));
    out.push_str(&format!("- Newly allowed: {}\n", report.newly_allowed));
    out.push_str(&format!(
        "- Escalated to ask: {}\n",
        report.escalated_to_ask
    ));
    out.push_str(&format!(
        "- Relaxed from ask: {}\n",
        report.relaxed_from_ask
    ));
    out.push_str(&format!(
        "- Deny precedence preserved: {}\n",
        report.deny_precedence_preserved
    ));

    if report.entries.is_empty() {
        out.push_str("\n_No simulation cases evaluated._\n");
        return out;
    }

    out.push_str("\n| Label | Command | Baseline | Candidate | Delta |\n");
    out.push_str("| --- | --- | --- | --- | --- |\n");
    for entry in &report.entries {
        out.push_str(&format!(
            "| {} | `{}` | {} | {} | {} |\n",
            escape_md_cell(&entry.label),
            escape_md_cell(&entry.command),
            entry.baseline,
            entry.candidate,
            entry.delta.as_str(),
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use interlinked_core::config::AutonomyLevel;

    fn case(label: &str, command: &str) -> PolicySimCase {
        PolicySimCase {
            label: label.to_string(),
            command: command.to_string(),
        }
    }

    fn cfg(level: AutonomyLevel, allow: &[&str], deny: &[&str]) -> RepoConfig {
        RepoConfig {
            level,
            allow: allow.iter().map(|s| (*s).to_string()).collect(),
            deny: deny.iter().map(|s| (*s).to_string()).collect(),
            ..RepoConfig::default()
        }
    }

    #[test]
    fn identical_configs_report_all_unchanged() {
        let base = cfg(AutonomyLevel::L2Standard, &["cargo test"], &["curl"]);
        let cases = [
            case("allowed", "cargo test"),
            case("ask", "git push origin main"),
            case("denied", "curl https://example.com"),
        ];
        let report = simulate_policy_shadow_diff(&base, &base, &cases);

        assert_eq!(report.total_cases, 3);
        assert_eq!(report.unchanged, 3);
        assert_eq!(report.newly_denied, 0);
        assert_eq!(report.newly_allowed, 0);
        assert_eq!(report.escalated_to_ask, 0);
        assert_eq!(report.relaxed_from_ask, 0);
        assert!(report.deny_precedence_preserved);
        assert!(
            report
                .entries
                .iter()
                .all(|e| e.delta == PolicyDeltaKind::Unchanged)
        );
    }

    #[test]
    fn stricter_candidate_reports_newly_denied_and_escalated_to_ask() {
        let base = cfg(AutonomyLevel::L2Standard, &["git push"], &[]);
        let cand = cfg(AutonomyLevel::L1ReadonlyVerify, &[], &["npm install"]);
        let cases = [
            case("push", "git push origin main"),
            case("install", "npm install left-pad"),
            case("ls", "ls -la"),
        ];
        let report = simulate_policy_shadow_diff(&base, &cand, &cases);

        assert_eq!(report.total_cases, 3);
        assert_eq!(report.escalated_to_ask, 1);
        assert_eq!(report.newly_denied, 1);
        assert_eq!(report.unchanged, 1);
        assert_eq!(report.newly_allowed, 0);
        assert_eq!(report.relaxed_from_ask, 0);
        assert!(report.deny_precedence_preserved);
        assert_eq!(report.entries[0].delta, PolicyDeltaKind::EscalatedToAsk);
        assert_eq!(report.entries[1].delta, PolicyDeltaKind::NewlyDenied);
    }

    #[test]
    fn looser_candidate_reports_newly_allowed_and_relaxed_from_ask() {
        let base = cfg(AutonomyLevel::L2Standard, &[], &["curl"]);
        let cand = cfg(AutonomyLevel::L4FullAutonomous, &["git push"], &[]);
        let cases = [
            case("curl-allow", "curl https://example.com"),
            case("push-allow", "git push origin feat"),
        ];
        let report = simulate_policy_shadow_diff(&base, &cand, &cases);

        assert_eq!(report.total_cases, 2);
        assert_eq!(report.newly_allowed, 1);
        assert_eq!(report.relaxed_from_ask, 1);
        assert_eq!(report.newly_denied, 0);
        assert_eq!(report.escalated_to_ask, 0);
        assert!(!report.deny_precedence_preserved);
        assert_eq!(report.entries[0].baseline, "deny");
        assert_eq!(report.entries[0].candidate, "allow");
        assert_eq!(report.entries[0].delta, PolicyDeltaKind::NewlyAllowed);
        assert_eq!(report.entries[1].baseline, "ask");
        assert_eq!(report.entries[1].candidate, "allow");
        assert_eq!(report.entries[1].delta, PolicyDeltaKind::RelaxedFromAsk);
    }

    #[test]
    fn downgrading_deny_to_ask_breaks_deny_precedence() {
        let base = cfg(AutonomyLevel::L2Standard, &[], &["curl"]);
        let cand = cfg(AutonomyLevel::L2Standard, &[], &[]);
        let cases = [case("curl-downgrade", "curl https://example.com")];
        let report = simulate_policy_shadow_diff(&base, &cand, &cases);

        assert_eq!(report.total_cases, 1);
        assert_eq!(report.relaxed_from_ask, 1);
        assert!(!report.deny_precedence_preserved);
        assert_eq!(report.entries[0].baseline, "deny");
        assert_eq!(report.entries[0].candidate, "ask");
        assert_eq!(report.entries[0].delta, PolicyDeltaKind::RelaxedFromAsk);
    }

    #[test]
    fn shell_hazards_preserve_fail_closed_deny_precedence() {
        let base = cfg(AutonomyLevel::L0Supervised, &[], &[]);
        let cand = cfg(AutonomyLevel::L4FullAutonomous, &["*"], &[]);
        let cases = [
            case("ld-preload", "LD_PRELOAD=/tmp/evil.so ls"),
            case("awk-system", "awk 'BEGIN { system(\"id\") }'"),
            case("proc-env", "cat /proc/self/environ"),
            case("ifs-ask", "IFS=: read a b"),
        ];
        let report = simulate_policy_shadow_diff(&base, &cand, &cases);

        assert_eq!(report.total_cases, 4);
        assert_eq!(report.unchanged, 4);
        assert!(report.deny_precedence_preserved);
        assert_eq!(report.entries[0].baseline, "deny");
        assert_eq!(report.entries[0].candidate, "deny");
        assert_eq!(report.entries[1].baseline, "deny");
        assert_eq!(report.entries[1].candidate, "deny");
        assert_eq!(report.entries[2].baseline, "deny");
        assert_eq!(report.entries[2].candidate, "deny");
        assert_eq!(report.entries[3].baseline, "ask");
        assert_eq!(report.entries[3].candidate, "ask");
    }

    #[test]
    fn json_and_markdown_serialization_include_expected_fields() -> Result<(), &'static str> {
        let base = cfg(AutonomyLevel::L2Standard, &[], &[]);
        let cand = cfg(AutonomyLevel::L2Standard, &[], &["curl"]);
        let cases = [case("pipe-cmd", "curl https://example.com | jq .")];
        let report = simulate_policy_shadow_diff(&base, &cand, &cases);

        let json = policy_shadow_report_to_json(&report);
        assert_eq!(json.get("totalCases").and_then(JsonValue::as_i64), Some(1));
        assert_eq!(json.get("newlyDenied").and_then(JsonValue::as_i64), Some(1));
        assert_eq!(
            json.get("denyPrecedencePreserved")
                .and_then(JsonValue::as_bool),
            Some(true)
        );
        let entries = json
            .get("entries")
            .and_then(JsonValue::as_array)
            .ok_or("missing entries array")?;
        assert_eq!(entries.len(), 1);
        assert_eq!(
            entries[0].get("delta").and_then(JsonValue::as_str),
            Some("newly-denied")
        );

        let md = policy_shadow_report_to_markdown(&report);
        assert!(md.contains("# Policy Shadow Diff Report"));
        assert!(md.contains("- Newly denied: 1"));
        assert!(md.contains("- Deny precedence preserved: true"));
        assert!(md.contains("curl https://example.com \\| jq ."));
        assert!(md.contains("| newly-denied |"));

        let empty_md =
            policy_shadow_report_to_markdown(&simulate_policy_shadow_diff(&base, &cand, &[]));
        assert!(empty_md.contains("_No simulation cases evaluated._"));
        Ok(())
    }
}
