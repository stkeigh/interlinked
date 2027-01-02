//! Deterministic gate evidence bundle construction and monotonic ratchet checks.
//!
//! Pure Ring-1 Sans-I/O module: performs no filesystem, network, or process I/O and
//! compiles cleanly on `wasm32-wasip1`.

use std::collections::{BTreeMap, BTreeSet};

use interlinked_core::json::JsonValue;
use interlinked_core::sha256::sha256_hex;

/// Schema version emitted by [`build_evidence_bundle`].
pub const EVIDENCE_BUNDLE_SCHEMA_VERSION: u32 = 1;

const DIGEST_DOMAIN_TAG: &[u8] = b"interlinked-gate-evidence-v1\0";

/// Outcome verdict for an individual verification gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum GateVerdictKind {
    Pass,
    Fail,
    Skipped,
}

impl GateVerdictKind {
    /// Returns the canonical lowercase verdict label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Skipped => "skipped",
        }
    }
}

/// Sanitized, single-gate evidence record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateEvidenceItem {
    pub gate_id: String,
    pub category: String,
    pub verdict: GateVerdictKind,
    pub duration_ms: u64,
    pub summary: String,
}

/// Canonically ordered, digest-sealed collection of gate evidence records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateEvidenceBundle {
    pub schema_version: u32,
    pub items: Vec<GateEvidenceItem>,
    pub pass_count: usize,
    pub fail_count: usize,
    pub digest_hex: String,
}

/// Result of enforcing a monotonic pass ratchet from baseline to candidate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RatchetCheckReport {
    pub allowed: bool,
    pub baseline_passes: usize,
    pub candidate_passes: usize,
    pub new_failures: Vec<String>,
}

/// Strips Unicode control characters from a single evidence text field.
fn sanitize_text(raw: &str) -> String {
    raw.chars().filter(|ch| !ch.is_control()).collect()
}

fn sanitize_item(item: GateEvidenceItem) -> GateEvidenceItem {
    GateEvidenceItem {
        gate_id: sanitize_text(&item.gate_id),
        category: sanitize_text(&item.category),
        verdict: item.verdict,
        duration_ms: item.duration_ms,
        summary: sanitize_text(&item.summary),
    }
}

fn push_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(bytes);
}

fn compute_bundle_digest(
    schema_version: u32,
    items: &[GateEvidenceItem],
    pass_count: usize,
    fail_count: usize,
) -> String {
    let mut buf = Vec::with_capacity(DIGEST_DOMAIN_TAG.len() + 64 + items.len() * 64);
    buf.extend_from_slice(DIGEST_DOMAIN_TAG);
    buf.extend_from_slice(&schema_version.to_be_bytes());
    buf.extend_from_slice(&(u64::try_from(pass_count).unwrap_or(u64::MAX)).to_be_bytes());
    buf.extend_from_slice(&(u64::try_from(fail_count).unwrap_or(u64::MAX)).to_be_bytes());
    buf.extend_from_slice(&(u64::try_from(items.len()).unwrap_or(u64::MAX)).to_be_bytes());

    for item in items {
        push_len_prefixed(&mut buf, item.gate_id.as_bytes());
        push_len_prefixed(&mut buf, item.category.as_bytes());
        push_len_prefixed(&mut buf, item.verdict.as_str().as_bytes());
        buf.extend_from_slice(&item.duration_ms.to_be_bytes());
        push_len_prefixed(&mut buf, item.summary.as_bytes());
    }

    sha256_hex(&buf)
}

/// Builds a sanitized, deterministically sorted, SHA-256-digested evidence bundle.
#[must_use]
pub fn build_evidence_bundle(items: Vec<GateEvidenceItem>) -> GateEvidenceBundle {
    let mut sanitized: Vec<GateEvidenceItem> = items.into_iter().map(sanitize_item).collect();
    sanitized.sort_by(|a, b| {
        a.gate_id
            .cmp(&b.gate_id)
            .then_with(|| a.category.cmp(&b.category))
            .then_with(|| a.verdict.as_str().cmp(b.verdict.as_str()))
            .then_with(|| a.duration_ms.cmp(&b.duration_ms))
            .then_with(|| a.summary.cmp(&b.summary))
    });

    let mut pass_count = 0usize;
    let mut fail_count = 0usize;
    for item in &sanitized {
        match item.verdict {
            GateVerdictKind::Pass => pass_count = pass_count.saturating_add(1),
            GateVerdictKind::Fail => fail_count = fail_count.saturating_add(1),
            GateVerdictKind::Skipped => {}
        }
    }

    let digest_hex = compute_bundle_digest(
        EVIDENCE_BUNDLE_SCHEMA_VERSION,
        &sanitized,
        pass_count,
        fail_count,
    );

    GateEvidenceBundle {
        schema_version: EVIDENCE_BUNDLE_SCHEMA_VERSION,
        items: sanitized,
        pass_count,
        fail_count,
        digest_hex,
    }
}

/// Verifies that `candidate` does not regress any passing gate from `baseline`.
///
/// Fails closed (`allowed = false`) if:
/// - `candidate.fail_count > 0` or any candidate item has [`GateVerdictKind::Fail`],
/// - `candidate.pass_count < baseline.pass_count`, or
/// - any previously passing `gate_id` in `baseline` regressed to `Fail`/`Skipped` or
///   is missing in `candidate` (recorded in sorted `new_failures`).
#[must_use]
pub fn check_monotonic_ratchet(
    baseline: &GateEvidenceBundle,
    candidate: &GateEvidenceBundle,
) -> RatchetCheckReport {
    let mut candidate_all_pass: BTreeMap<&str, bool> = BTreeMap::new();
    let mut candidate_has_fail = candidate.fail_count > 0;
    for item in &candidate.items {
        if item.verdict == GateVerdictKind::Fail {
            candidate_has_fail = true;
        }
        let is_pass = item.verdict == GateVerdictKind::Pass;
        candidate_all_pass
            .entry(item.gate_id.as_str())
            .and_modify(|prev| *prev = *prev && is_pass)
            .or_insert(is_pass);
    }

    let mut regressed: BTreeSet<String> = BTreeSet::new();
    for item in &baseline.items {
        if item.verdict != GateVerdictKind::Pass {
            continue;
        }
        let still_passing = candidate_all_pass
            .get(item.gate_id.as_str())
            .copied()
            .unwrap_or(false);
        if !still_passing {
            regressed.insert(item.gate_id.clone());
        }
    }

    let new_failures: Vec<String> = regressed.into_iter().collect();
    let allowed = !candidate_has_fail
        && candidate.pass_count >= baseline.pass_count
        && new_failures.is_empty();

    RatchetCheckReport {
        allowed,
        baseline_passes: baseline.pass_count,
        candidate_passes: candidate.pass_count,
        new_failures,
    }
}

fn usize_to_json_int(value: usize) -> JsonValue {
    JsonValue::Int(i64::try_from(value).unwrap_or(i64::MAX))
}

fn item_to_json(item: &GateEvidenceItem) -> JsonValue {
    let mut map = BTreeMap::new();
    map.insert("gateId".to_string(), JsonValue::Str(item.gate_id.clone()));
    map.insert(
        "category".to_string(),
        JsonValue::Str(item.category.clone()),
    );
    map.insert(
        "verdict".to_string(),
        JsonValue::Str(item.verdict.as_str().to_string()),
    );
    map.insert(
        "durationMs".to_string(),
        JsonValue::Int(i64::try_from(item.duration_ms).unwrap_or(i64::MAX)),
    );
    map.insert("summary".to_string(), JsonValue::Str(item.summary.clone()));
    JsonValue::Object(map)
}

/// Serializes a [`GateEvidenceBundle`] into a deterministic [`JsonValue`] object.
#[must_use]
pub fn evidence_bundle_to_json(bundle: &GateEvidenceBundle) -> JsonValue {
    let mut map = BTreeMap::new();
    map.insert(
        "schemaVersion".to_string(),
        JsonValue::Int(i64::from(bundle.schema_version)),
    );
    map.insert(
        "items".to_string(),
        JsonValue::Array(bundle.items.iter().map(item_to_json).collect()),
    );
    map.insert(
        "passCount".to_string(),
        usize_to_json_int(bundle.pass_count),
    );
    map.insert(
        "failCount".to_string(),
        usize_to_json_int(bundle.fail_count),
    );
    map.insert(
        "digestHex".to_string(),
        JsonValue::Str(bundle.digest_hex.clone()),
    );
    JsonValue::Object(map)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_item(gate_id: &str, verdict: GateVerdictKind, duration_ms: u64) -> GateEvidenceItem {
        GateEvidenceItem {
            gate_id: gate_id.to_string(),
            category: "static".to_string(),
            verdict,
            duration_ms,
            summary: format!("summary-{gate_id}"),
        }
    }

    #[test]
    fn verdict_as_str_is_canonical() {
        assert_eq!(GateVerdictKind::Pass.as_str(), "pass");
        assert_eq!(GateVerdictKind::Fail.as_str(), "fail");
        assert_eq!(GateVerdictKind::Skipped.as_str(), "skipped");
    }

    #[test]
    fn digest_is_deterministic_regardless_of_input_order() {
        let a = build_evidence_bundle(vec![
            mk_item("gate-c", GateVerdictKind::Skipped, 0),
            mk_item("gate-a", GateVerdictKind::Pass, 12),
            mk_item("gate-b", GateVerdictKind::Fail, 45),
        ]);
        let b = build_evidence_bundle(vec![
            mk_item("gate-b", GateVerdictKind::Fail, 45),
            mk_item("gate-c", GateVerdictKind::Skipped, 0),
            mk_item("gate-a", GateVerdictKind::Pass, 12),
        ]);

        assert_eq!(a.schema_version, EVIDENCE_BUNDLE_SCHEMA_VERSION);
        assert_eq!(a.pass_count, 1);
        assert_eq!(a.fail_count, 1);
        assert_eq!(a.items.len(), 3);
        assert_eq!(a.items[0].gate_id, "gate-a");
        assert_eq!(a.items[1].gate_id, "gate-b");
        assert_eq!(a.items[2].gate_id, "gate-c");
        assert_eq!(a.digest_hex.len(), 64);
        assert!(
            a.digest_hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        assert_eq!(a, b);
    }

    #[test]
    fn sanitizes_control_characters_before_sorting_and_digesting() {
        let dirty = build_evidence_bundle(vec![GateEvidenceItem {
            gate_id: "gate\x1b-a\n".to_string(),
            category: "sec\r\turity".to_string(),
            verdict: GateVerdictKind::Pass,
            duration_ms: 5,
            summary: "ok\x00\x07done".to_string(),
        }]);
        let clean = build_evidence_bundle(vec![GateEvidenceItem {
            gate_id: "gate-a".to_string(),
            category: "security".to_string(),
            verdict: GateVerdictKind::Pass,
            duration_ms: 5,
            summary: "okdone".to_string(),
        }]);

        assert_eq!(dirty.items[0].gate_id, "gate-a");
        assert_eq!(dirty.items[0].category, "security");
        assert_eq!(dirty.items[0].summary, "okdone");
        assert_eq!(dirty.digest_hex, clean.digest_hex);
    }

    #[test]
    fn ratchet_allows_equal_or_increasing_passes_without_failures() {
        let baseline = build_evidence_bundle(vec![
            mk_item("g1", GateVerdictKind::Pass, 1),
            mk_item("g2", GateVerdictKind::Pass, 2),
        ]);
        let candidate = build_evidence_bundle(vec![
            mk_item("g1", GateVerdictKind::Pass, 1),
            mk_item("g2", GateVerdictKind::Pass, 2),
            mk_item("g3", GateVerdictKind::Pass, 3),
        ]);

        let report = check_monotonic_ratchet(&baseline, &candidate);
        assert!(report.allowed);
        assert_eq!(report.baseline_passes, 2);
        assert_eq!(report.candidate_passes, 3);
        assert!(report.new_failures.is_empty());
    }

    #[test]
    fn ratchet_rejects_regressed_fail_and_skipped_gates() {
        let baseline = build_evidence_bundle(vec![
            mk_item("z-gate", GateVerdictKind::Pass, 1),
            mk_item("a-gate", GateVerdictKind::Pass, 2),
            mk_item("m-gate", GateVerdictKind::Pass, 3),
        ]);
        let candidate = build_evidence_bundle(vec![
            mk_item("z-gate", GateVerdictKind::Fail, 1),
            mk_item("a-gate", GateVerdictKind::Skipped, 2),
            mk_item("m-gate", GateVerdictKind::Pass, 3),
        ]);

        let report = check_monotonic_ratchet(&baseline, &candidate);
        assert!(!report.allowed);
        assert_eq!(report.baseline_passes, 3);
        assert_eq!(report.candidate_passes, 1);
        assert_eq!(
            report.new_failures,
            vec!["a-gate".to_string(), "z-gate".to_string()]
        );
    }

    #[test]
    fn ratchet_rejects_missing_previously_passing_gate() {
        let baseline = build_evidence_bundle(vec![
            mk_item("g1", GateVerdictKind::Pass, 1),
            mk_item("g2", GateVerdictKind::Pass, 2),
        ]);
        let candidate = build_evidence_bundle(vec![
            mk_item("g1", GateVerdictKind::Pass, 1),
            mk_item("g3", GateVerdictKind::Pass, 3),
        ]);

        let report = check_monotonic_ratchet(&baseline, &candidate);
        assert!(!report.allowed);
        assert_eq!(report.baseline_passes, 2);
        assert_eq!(report.candidate_passes, 2);
        assert_eq!(report.new_failures, vec!["g2".to_string()]);
    }

    #[test]
    fn ratchet_fails_closed_on_new_failing_gate_and_duplicate_conflict() {
        let baseline = build_evidence_bundle(vec![mk_item("g1", GateVerdictKind::Pass, 1)]);
        let with_new_fail = build_evidence_bundle(vec![
            mk_item("g1", GateVerdictKind::Pass, 1),
            mk_item("g2", GateVerdictKind::Fail, 2),
        ]);
        let report_new_fail = check_monotonic_ratchet(&baseline, &with_new_fail);
        assert!(!report_new_fail.allowed);
        assert!(report_new_fail.new_failures.is_empty());

        let with_dup_fail = build_evidence_bundle(vec![
            mk_item("g1", GateVerdictKind::Pass, 1),
            mk_item("g1", GateVerdictKind::Fail, 2),
        ]);
        let report_dup_fail = check_monotonic_ratchet(&baseline, &with_dup_fail);
        assert!(!report_dup_fail.allowed);
        assert_eq!(report_dup_fail.new_failures, vec!["g1".to_string()]);
    }

    #[test]
    fn json_serialization_emits_expected_schema() -> Result<(), String> {
        let bundle = build_evidence_bundle(vec![
            mk_item("g2", GateVerdictKind::Skipped, 0),
            mk_item("g1", GateVerdictKind::Pass, 17),
        ]);
        let json = evidence_bundle_to_json(&bundle);

        assert_eq!(
            json.get("schemaVersion").and_then(JsonValue::as_i64),
            Some(i64::from(EVIDENCE_BUNDLE_SCHEMA_VERSION))
        );
        assert_eq!(json.get("passCount").and_then(JsonValue::as_i64), Some(1));
        assert_eq!(json.get("failCount").and_then(JsonValue::as_i64), Some(0));
        assert_eq!(
            json.get("digestHex").and_then(JsonValue::as_str),
            Some(bundle.digest_hex.as_str())
        );

        let items = json
            .get("items")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| "missing items array".to_string())?;
        assert_eq!(items.len(), 2);
        assert_eq!(
            items[0].get("gateId").and_then(JsonValue::as_str),
            Some("g1")
        );
        assert_eq!(
            items[0].get("category").and_then(JsonValue::as_str),
            Some("static")
        );
        assert_eq!(
            items[0].get("verdict").and_then(JsonValue::as_str),
            Some("pass")
        );
        assert_eq!(
            items[0].get("durationMs").and_then(JsonValue::as_i64),
            Some(17)
        );
        assert_eq!(
            items[0].get("summary").and_then(JsonValue::as_str),
            Some("summary-g1")
        );
        assert_eq!(
            items[1].get("verdict").and_then(JsonValue::as_str),
            Some("skipped")
        );
        Ok(())
    }
}
