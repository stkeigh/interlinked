//! Constrained JSON-enum action-grammar validator and local SLM savings ledger.
//!
//! Validates compact JSON action envelopes emitted by a local SLM against an
//! explicit allowlist of action names and argument keys, rejecting oversized
//! inputs, control characters, unknown actions, unexpected keys, and non-scalar
//! or oversized argument values fail-closed.

use std::collections::BTreeMap;

use interlinked_core::json::{JsonValue, parse_json};

use crate::client::BrainError;

/// Maximum UTF-8 byte length accepted for a serialized action JSON envelope.
pub const MAX_ACTION_JSON_BYTES: usize = 4_096;

/// Maximum number of argument entries permitted in a single action call.
pub const MAX_ACTION_ARGS: usize = 16;

const MAX_ACTION_ARG_VALUE_BYTES: usize = 512;

/// Allowlist specification for a single constrained action enum variant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowedActionSpec {
    pub action: String,
    pub allowed_arg_keys: Vec<String>,
    pub requires_confirm: bool,
}

/// Validated action call parsed from a constrained JSON-enum envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedActionCall {
    pub action: String,
    pub args: BTreeMap<String, String>,
    pub requires_confirm: bool,
}

/// Validates a constrained JSON-enum action envelope against `allowed`.
///
/// Rejects oversized payloads, control characters (raw or escaped), non-object
/// roots, unexpected top-level keys, missing or unknown actions, non-object
/// `"args"`, unexpected argument keys, more than [`MAX_ACTION_ARGS`] arguments,
/// and non-scalar or oversized (`> 512` byte) argument values.
pub fn validate_action_enum_json(
    raw: &str,
    allowed: &[AllowedActionSpec],
) -> Result<ValidatedActionCall, BrainError> {
    if raw.len() > MAX_ACTION_JSON_BYTES {
        return Err(BrainError::MalformedResponse(format!(
            "action JSON payload ({} bytes) exceeds limit ({MAX_ACTION_JSON_BYTES} bytes)",
            raw.len()
        )));
    }
    if raw.chars().any(char::is_control) {
        return Err(BrainError::MalformedResponse(
            "action JSON payload contains forbidden control characters".to_string(),
        ));
    }

    let parsed = parse_json(raw)
        .map_err(|err| BrainError::MalformedResponse(format!("invalid action JSON: {err}")))?;
    let root = parsed.as_object().ok_or_else(|| {
        BrainError::MalformedResponse("action JSON root must be an object".into())
    })?;

    validate_top_level_keys(root)?;
    let spec = resolve_action_spec(root, allowed)?;
    let args = parse_validated_args(root, spec)?;

    Ok(ValidatedActionCall {
        action: spec.action.clone(),
        args,
        requires_confirm: spec.requires_confirm,
    })
}

fn validate_top_level_keys(root: &BTreeMap<String, JsonValue>) -> Result<(), BrainError> {
    for key in root.keys() {
        if key != "action" && key != "args" {
            return Err(BrainError::MalformedResponse(format!(
                "unexpected top-level action field '{key}'"
            )));
        }
    }
    Ok(())
}

fn resolve_action_spec<'a>(
    root: &BTreeMap<String, JsonValue>,
    allowed: &'a [AllowedActionSpec],
) -> Result<&'a AllowedActionSpec, BrainError> {
    let action = root
        .get("action")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            BrainError::MalformedResponse("action JSON missing string 'action' field".into())
        })?;
    if action.trim().is_empty() || action.chars().any(char::is_control) {
        return Err(BrainError::MalformedResponse(
            "action name must be non-empty and free of control characters".into(),
        ));
    }
    allowed
        .iter()
        .find(|spec| spec.action == action)
        .ok_or_else(|| BrainError::MalformedResponse(format!("unknown action '{action}'")))
}

fn parse_validated_args(
    root: &BTreeMap<String, JsonValue>,
    spec: &AllowedActionSpec,
) -> Result<BTreeMap<String, String>, BrainError> {
    let Some(raw_args) = root.get("args") else {
        return Ok(BTreeMap::new());
    };
    let args_obj = raw_args.as_object().ok_or_else(|| {
        BrainError::MalformedResponse("action 'args' field must be an object".into())
    })?;
    if args_obj.len() > MAX_ACTION_ARGS {
        return Err(BrainError::MalformedResponse(format!(
            "action args count ({}) exceeds limit ({MAX_ACTION_ARGS})",
            args_obj.len()
        )));
    }

    let mut validated = BTreeMap::new();
    for (key, value) in args_obj {
        if key.trim().is_empty() || key.chars().any(char::is_control) {
            return Err(BrainError::MalformedResponse(
                "action arg key must be non-empty and free of control characters".into(),
            ));
        }
        if !spec
            .allowed_arg_keys
            .iter()
            .any(|allowed_key| allowed_key == key)
        {
            return Err(BrainError::MalformedResponse(format!(
                "unexpected arg key '{key}' for action '{}'",
                spec.action
            )));
        }
        let scalar = extract_bounded_scalar(key, value)?;
        validated.insert(key.clone(), scalar);
    }
    Ok(validated)
}

fn extract_bounded_scalar(key: &str, value: &JsonValue) -> Result<String, BrainError> {
    let rendered = match value {
        JsonValue::Str(s) => {
            if s.chars().any(char::is_control) {
                return Err(BrainError::MalformedResponse(format!(
                    "arg '{key}' contains forbidden control characters"
                )));
            }
            s.clone()
        }
        JsonValue::Int(n) => n.to_string(),
        JsonValue::Float(f) if f.is_finite() => f.to_string(),
        JsonValue::Bool(b) => b.to_string(),
        JsonValue::Float(_) | JsonValue::Null | JsonValue::Array(_) | JsonValue::Object(_) => {
            return Err(BrainError::MalformedResponse(format!(
                "arg '{key}' must be a finite scalar value"
            )));
        }
    };
    if rendered.len() > MAX_ACTION_ARG_VALUE_BYTES {
        return Err(BrainError::MalformedResponse(format!(
            "arg '{key}' value ({} bytes) exceeds limit ({MAX_ACTION_ARG_VALUE_BYTES} bytes)",
            rendered.len()
        )));
    }
    Ok(rendered)
}

/// Snapshot of local SLM settlement share and estimated cost savings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SlmSavingsSnapshot {
    pub local_settled_turns: u64,
    pub frontier_escalated_turns: u64,
    pub local_share_permille: u16,
    pub estimated_frontier_cost_nano_usd: u128,
    pub actual_cost_nano_usd: u128,
    pub saved_nano_usd: u128,
}

/// Saturating ledger tracking turns settled locally versus escalated to frontier models.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SlmSavingsLedger {
    local_settled_turns: u64,
    frontier_escalated_turns: u64,
    estimated_frontier_cost_nano_usd: u128,
    actual_cost_nano_usd: u128,
}

impl SlmSavingsLedger {
    /// Creates an empty [`SlmSavingsLedger`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            local_settled_turns: 0,
            frontier_escalated_turns: 0,
            estimated_frontier_cost_nano_usd: 0,
            actual_cost_nano_usd: 0,
        }
    }

    /// Records a turn settled locally against its estimated frontier baseline cost.
    pub fn record_local_settled(&mut self, baseline_frontier_nano_usd: u128, local_nano_usd: u128) {
        self.local_settled_turns = self.local_settled_turns.saturating_add(1);
        self.estimated_frontier_cost_nano_usd = self
            .estimated_frontier_cost_nano_usd
            .saturating_add(baseline_frontier_nano_usd);
        self.actual_cost_nano_usd = self.actual_cost_nano_usd.saturating_add(local_nano_usd);
    }

    /// Records a turn escalated to a frontier model.
    pub fn record_frontier_escalation(&mut self, frontier_nano_usd: u128) {
        self.frontier_escalated_turns = self.frontier_escalated_turns.saturating_add(1);
        self.estimated_frontier_cost_nano_usd = self
            .estimated_frontier_cost_nano_usd
            .saturating_add(frontier_nano_usd);
        self.actual_cost_nano_usd = self.actual_cost_nano_usd.saturating_add(frontier_nano_usd);
    }

    /// Returns a point-in-time [`SlmSavingsSnapshot`] computed with saturating arithmetic.
    #[must_use]
    pub fn snapshot(&self) -> SlmSavingsSnapshot {
        let total_turns = self
            .local_settled_turns
            .saturating_add(self.frontier_escalated_turns);
        let local_share_permille = if total_turns == 0 {
            0
        } else {
            let scaled = u128::from(self.local_settled_turns).saturating_mul(1_000)
                / u128::from(total_turns);
            u16::try_from(scaled.min(1_000)).unwrap_or(1_000)
        };
        let saved_nano_usd = self
            .estimated_frontier_cost_nano_usd
            .saturating_sub(self.actual_cost_nano_usd);

        SlmSavingsSnapshot {
            local_settled_turns: self.local_settled_turns,
            frontier_escalated_turns: self.frontier_escalated_turns,
            local_share_permille,
            estimated_frontier_cost_nano_usd: self.estimated_frontier_cost_nano_usd,
            actual_cost_nano_usd: self.actual_cost_nano_usd,
            saved_nano_usd,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_specs() -> Vec<AllowedActionSpec> {
        vec![
            AllowedActionSpec {
                action: "read_file".to_string(),
                allowed_arg_keys: vec!["path".to_string(), "max_lines".to_string()],
                requires_confirm: false,
            },
            AllowedActionSpec {
                action: "apply_patch".to_string(),
                allowed_arg_keys: vec!["target".to_string(), "dry_run".to_string()],
                requires_confirm: true,
            },
        ]
    }

    #[test]
    fn accepts_valid_action_call_with_scalar_args() -> Result<(), BrainError> {
        let specs = sample_specs();
        let raw = r#"{"action":"apply_patch","args":{"target":"src/lib.rs","dry_run":true}}"#;
        let call = validate_action_enum_json(raw, &specs)?;

        assert_eq!(call.action, "apply_patch");
        assert!(call.requires_confirm);
        assert_eq!(
            call.args.get("target").map(String::as_str),
            Some("src/lib.rs")
        );
        assert_eq!(call.args.get("dry_run").map(String::as_str), Some("true"));

        let no_args = validate_action_enum_json(r#"{"action":"read_file"}"#, &specs)?;
        assert_eq!(no_args.action, "read_file");
        assert!(!no_args.requires_confirm);
        assert!(no_args.args.is_empty());
        Ok(())
    }

    #[test]
    fn rejects_unknown_action_and_missing_action() {
        let specs = sample_specs();
        assert!(matches!(
            validate_action_enum_json(r#"{"action":"delete_all"}"#, &specs),
            Err(BrainError::MalformedResponse(_))
        ));
        assert!(matches!(
            validate_action_enum_json(r#"{"args":{}}"#, &specs),
            Err(BrainError::MalformedResponse(_))
        ));
        assert!(matches!(
            validate_action_enum_json(r#"{"action":"read_file","extra":1}"#, &specs),
            Err(BrainError::MalformedResponse(_))
        ));
    }

    #[test]
    fn rejects_unexpected_arg_key_and_non_object_or_excess_args() {
        let specs = sample_specs();
        assert!(matches!(
            validate_action_enum_json(r#"{"action":"read_file","args":{"shell":"rm"}}"#, &specs),
            Err(BrainError::MalformedResponse(_))
        ));
        assert!(matches!(
            validate_action_enum_json(r#"{"action":"read_file","args":["x"]}"#, &specs),
            Err(BrainError::MalformedResponse(_))
        ));

        let mut many_keys = Vec::new();
        let mut entries = Vec::new();
        for idx in 0..=MAX_ACTION_ARGS {
            let key = format!("k{idx}");
            entries.push(format!("\"{key}\":\"v\""));
            many_keys.push(key);
        }
        let many_spec = vec![AllowedActionSpec {
            action: "bulk".to_string(),
            allowed_arg_keys: many_keys,
            requires_confirm: false,
        }];
        let raw = format!(r#"{{"action":"bulk","args":{{{}}}}}"#, entries.join(","));
        assert!(matches!(
            validate_action_enum_json(&raw, &many_spec),
            Err(BrainError::MalformedResponse(_))
        ));
    }

    #[test]
    fn rejects_control_chars_and_non_scalar_or_oversized_values() {
        let specs = sample_specs();
        assert!(matches!(
            validate_action_enum_json(
                "{\"action\":\"read_file\",\"args\":{\"path\":\"a\nb\"}}",
                &specs
            ),
            Err(BrainError::MalformedResponse(_))
        ));
        assert!(matches!(
            validate_action_enum_json(
                r#"{"action":"read_file","args":{"path":"a\u0000b"}}"#,
                &specs
            ),
            Err(BrainError::MalformedResponse(_))
        ));
        assert!(matches!(
            validate_action_enum_json(
                r#"{"action":"read_file","args":{"path":{"nested":1}}}"#,
                &specs
            ),
            Err(BrainError::MalformedResponse(_))
        ));

        let oversized_val = "x".repeat(MAX_ACTION_ARG_VALUE_BYTES + 1);
        let raw_val = format!(r#"{{"action":"read_file","args":{{"path":"{oversized_val}"}}}}"#);
        assert!(matches!(
            validate_action_enum_json(&raw_val, &specs),
            Err(BrainError::MalformedResponse(_))
        ));

        let oversized_json = format!(
            r#"{{"action":"read_file","args":{{"path":"{}"}}}}"#,
            "y".repeat(MAX_ACTION_JSON_BYTES)
        );
        assert!(matches!(
            validate_action_enum_json(&oversized_json, &specs),
            Err(BrainError::MalformedResponse(_))
        ));
    }

    #[test]
    fn savings_ledger_tracks_local_share_and_saturates_safely() {
        let mut ledger = SlmSavingsLedger::new();
        assert_eq!(ledger.snapshot(), SlmSavingsSnapshot::default());

        ledger.record_local_settled(1_000, 100);
        ledger.record_local_settled(2_000, 200);
        ledger.record_frontier_escalation(3_000);
        ledger.record_frontier_escalation(4_000);

        let snap = ledger.snapshot();
        assert_eq!(snap.local_settled_turns, 2);
        assert_eq!(snap.frontier_escalated_turns, 2);
        assert_eq!(snap.local_share_permille, 500);
        assert_eq!(snap.estimated_frontier_cost_nano_usd, 10_000);
        assert_eq!(snap.actual_cost_nano_usd, 7_300);
        assert_eq!(snap.saved_nano_usd, 2_700);

        let mut sat = SlmSavingsLedger::new();
        sat.record_local_settled(10, 50);
        sat.record_local_settled(u128::MAX, 0);
        let sat_snap = sat.snapshot();
        assert_eq!(sat_snap.estimated_frontier_cost_nano_usd, u128::MAX);
        assert_eq!(sat_snap.local_share_permille, 1_000);
        assert_eq!(sat_snap.saved_nano_usd, u128::MAX - 50);
    }
}
