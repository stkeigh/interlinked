//! Deterministic Ring-1 sprint analytics, Kanban counts, cycle progress rollups,
//! JSON export, and byte-bounded Markdown digests for [`ProjectWorkspace`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use interlinked_core::json::JsonValue;
use interlinked_cortex::WorkItemState;

use crate::persist::decode_hash_hex;
use crate::work::{MAX_FOCUS_WIP, ProjectWorkspace};

/// Kanban column counts projected from [`WorkItemState`] values.
///
/// Mapping:
/// - `OnHold` -> `backlog`
/// - `NotStarted` -> `todo`
/// - `Working | Waiting { .. } | NeedsAnswer { .. }` -> `in_progress`
/// - `Merged | Closed` -> `done` (matching [`ProjectWorkspace::okr_rollup_permille`])
/// - `cancelled` remains `0` because [`WorkItemState`] has no cancelled variant.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KanbanCounts {
    pub backlog: usize,
    pub todo: usize,
    pub in_progress: usize,
    pub done: usize,
    pub cancelled: usize,
}

impl KanbanCounts {
    /// Increments the Kanban bucket corresponding to `state`.
    pub fn record(&mut self, state: &WorkItemState) {
        match state {
            WorkItemState::OnHold => self.backlog = self.backlog.saturating_add(1),
            WorkItemState::NotStarted => self.todo = self.todo.saturating_add(1),
            WorkItemState::Working
            | WorkItemState::Waiting { .. }
            | WorkItemState::NeedsAnswer { .. } => {
                self.in_progress = self.in_progress.saturating_add(1);
            }
            WorkItemState::Merged | WorkItemState::Closed => {
                self.done = self.done.saturating_add(1);
            }
        }
    }
}

/// Deterministic progress summary for a single iteration cycle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CycleSummary {
    pub cycle_id: String,
    pub title: String,
    pub total_items: usize,
    pub done_items: usize,
    pub completion_pct: u8,
}

/// Snapshot digest summarizing ideas, Kanban distribution, WIP compliance,
/// symbol contract drift, and per-cycle completion for a [`ProjectWorkspace`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SprintDigest {
    pub total_ideas: usize,
    pub promoted_ideas: usize,
    pub total_items: usize,
    pub focus_count: usize,
    pub focus_cap: usize,
    pub wip_compliant: bool,
    pub completion_pct: u8,
    pub kanban: KanbanCounts,
    pub drifted_item_ids: Vec<String>,
    pub cycle_summaries: Vec<CycleSummary>,
}

#[derive(Default)]
struct CycleAccum {
    title: String,
    total_items: usize,
    done_items: usize,
}

/// Computes a deterministic [`SprintDigest`] for `ws` against `current_hashes`.
///
/// `current_hashes` maps `"path::symbol_name"` keys to 64-character hex contract
/// digests. Keys that cannot be split on `"::"` or whose values fail hex decoding
/// are excluded so [`ProjectWorkspace::detect_contract_drift`] fails closed.
#[must_use]
pub fn compute_sprint_digest(
    ws: &ProjectWorkspace,
    current_hashes: &BTreeMap<String, String>,
) -> SprintDigest {
    let total_ideas = ws.ideas.ideas().len();
    let promoted_ideas = ws
        .ideas
        .ideas()
        .values()
        .filter(|card| card.promoted_work_item.is_some())
        .count();

    let mut kanban = KanbanCounts::default();
    let mut cycles = seed_cycles(ws);
    for item in ws.items.values() {
        kanban.record(&item.state);
        if let Some(cycle_id) = &item.cycle_id {
            record_cycle_item(&mut cycles, cycle_id, &item.state);
        }
    }

    let total_items = ws.items.len();
    let active_items = total_items.saturating_sub(kanban.cancelled);
    let completion_pct = compute_completion_pct(kanban.done, active_items);
    let focus_count = ws.focus.len();
    let drifted_item_ids = collect_drifted_item_ids(ws, current_hashes);
    let cycle_summaries = finalize_cycles(cycles);

    SprintDigest {
        total_ideas,
        promoted_ideas,
        total_items,
        focus_count,
        focus_cap: MAX_FOCUS_WIP,
        wip_compliant: focus_count <= MAX_FOCUS_WIP,
        completion_pct,
        kanban,
        drifted_item_ids,
        cycle_summaries,
    }
}

/// Serializes a [`SprintDigest`] into a deterministic [`JsonValue`].
#[must_use]
pub fn sprint_digest_to_json(digest: &SprintDigest) -> JsonValue {
    let mut root = BTreeMap::new();
    root.insert("total_ideas".to_string(), encode_usize(digest.total_ideas));
    root.insert(
        "promoted_ideas".to_string(),
        encode_usize(digest.promoted_ideas),
    );
    root.insert("total_items".to_string(), encode_usize(digest.total_items));
    root.insert("focus_count".to_string(), encode_usize(digest.focus_count));
    root.insert("focus_cap".to_string(), encode_usize(digest.focus_cap));
    root.insert(
        "wip_compliant".to_string(),
        JsonValue::Bool(digest.wip_compliant),
    );
    root.insert(
        "completion_pct".to_string(),
        JsonValue::Int(i64::from(digest.completion_pct)),
    );
    root.insert("kanban".to_string(), kanban_to_json(&digest.kanban));
    root.insert(
        "drifted_item_ids".to_string(),
        JsonValue::Array(
            digest
                .drifted_item_ids
                .iter()
                .cloned()
                .map(JsonValue::Str)
                .collect(),
        ),
    );
    root.insert(
        "cycle_summaries".to_string(),
        JsonValue::Array(
            digest
                .cycle_summaries
                .iter()
                .map(cycle_summary_to_json)
                .collect(),
        ),
    );
    JsonValue::Object(root)
}

/// Renders a deterministic Markdown representation of `digest`, strictly bounded
/// to at most `max_bytes` bytes on a valid UTF-8 character boundary.
#[must_use]
pub fn render_sprint_digest_markdown(digest: &SprintDigest, max_bytes: usize) -> String {
    let mut out = String::new();
    let wip_status = if digest.wip_compliant {
        "compliant"
    } else {
        "over cap"
    };

    let _ = writeln!(out, "# Sprint Digest");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "- Ideas: {} total ({} promoted)",
        digest.total_ideas, digest.promoted_ideas
    );
    let _ = writeln!(
        out,
        "- Items: {} total ({}% complete)",
        digest.total_items, digest.completion_pct
    );
    let _ = writeln!(
        out,
        "- Focus WIP: {}/{} ({wip_status})",
        digest.focus_count, digest.focus_cap
    );
    let _ = writeln!(
        out,
        "- Kanban: backlog={}, todo={}, in_progress={}, done={}, cancelled={}",
        digest.kanban.backlog,
        digest.kanban.todo,
        digest.kanban.in_progress,
        digest.kanban.done,
        digest.kanban.cancelled
    );
    let _ = writeln!(out, "- Drifted: {}", digest.drifted_item_ids.len());

    append_cycle_section(&mut out, &digest.cycle_summaries);
    append_drifted_section(&mut out, &digest.drifted_item_ids);

    truncate_utf8(out, max_bytes)
}

fn seed_cycles(ws: &ProjectWorkspace) -> BTreeMap<String, CycleAccum> {
    let mut cycles = BTreeMap::new();
    for cycle in ws.cycles.values() {
        cycles.insert(
            cycle.id.clone(),
            CycleAccum {
                title: cycle.name.clone(),
                total_items: 0,
                done_items: 0,
            },
        );
    }
    cycles
}

fn record_cycle_item(
    cycles: &mut BTreeMap<String, CycleAccum>,
    cycle_id: &str,
    state: &WorkItemState,
) {
    let entry = cycles
        .entry(cycle_id.to_string())
        .or_insert_with(|| CycleAccum {
            title: cycle_id.to_string(),
            total_items: 0,
            done_items: 0,
        });
    entry.total_items = entry.total_items.saturating_add(1);
    if matches!(state, WorkItemState::Merged | WorkItemState::Closed) {
        entry.done_items = entry.done_items.saturating_add(1);
    }
}

fn finalize_cycles(cycles: BTreeMap<String, CycleAccum>) -> Vec<CycleSummary> {
    cycles
        .into_iter()
        .map(|(cycle_id, accum)| {
            let completion_pct = compute_completion_pct(accum.done_items, accum.total_items);
            CycleSummary {
                cycle_id,
                title: accum.title,
                total_items: accum.total_items,
                done_items: accum.done_items,
                completion_pct,
            }
        })
        .collect()
}

fn collect_drifted_item_ids(
    ws: &ProjectWorkspace,
    current_hashes: &BTreeMap<String, String>,
) -> Vec<String> {
    let mut parsed_hashes = BTreeMap::new();
    for (key, hex_hash) in current_hashes {
        if let Some((path, symbol_name)) = key.split_once("::")
            && let Ok(digest) = decode_hash_hex(hex_hash, "current_hashes")
        {
            parsed_hashes.insert((path.to_string(), symbol_name.to_string()), digest);
        }
    }

    let drifted: BTreeSet<String> = ws
        .detect_contract_drift(&parsed_hashes)
        .into_iter()
        .map(|(item_id, _)| item_id.to_string())
        .collect();
    drifted.into_iter().collect()
}

fn compute_completion_pct(done: usize, active_total: usize) -> u8 {
    if active_total == 0 {
        return 0;
    }
    let done_u128 = done as u128;
    let total_u128 = active_total as u128;
    let numerator = done_u128.saturating_mul(100).saturating_add(total_u128 / 2);
    let pct = numerator / total_u128;
    u8::try_from(pct.min(100)).unwrap_or(100)
}

fn kanban_to_json(kanban: &KanbanCounts) -> JsonValue {
    let mut obj = BTreeMap::new();
    obj.insert("backlog".to_string(), encode_usize(kanban.backlog));
    obj.insert("todo".to_string(), encode_usize(kanban.todo));
    obj.insert("in_progress".to_string(), encode_usize(kanban.in_progress));
    obj.insert("done".to_string(), encode_usize(kanban.done));
    obj.insert("cancelled".to_string(), encode_usize(kanban.cancelled));
    JsonValue::Object(obj)
}

fn cycle_summary_to_json(summary: &CycleSummary) -> JsonValue {
    let mut obj = BTreeMap::new();
    obj.insert(
        "cycle_id".to_string(),
        JsonValue::Str(summary.cycle_id.clone()),
    );
    obj.insert("title".to_string(), JsonValue::Str(summary.title.clone()));
    obj.insert("total_items".to_string(), encode_usize(summary.total_items));
    obj.insert("done_items".to_string(), encode_usize(summary.done_items));
    obj.insert(
        "completion_pct".to_string(),
        JsonValue::Int(i64::from(summary.completion_pct)),
    );
    JsonValue::Object(obj)
}

fn encode_usize(value: usize) -> JsonValue {
    match i64::try_from(value) {
        Ok(n) => JsonValue::Int(n),
        Err(_) => JsonValue::Str(value.to_string()),
    }
}

fn append_cycle_section(out: &mut String, cycles: &[CycleSummary]) {
    if cycles.is_empty() {
        return;
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "## Cycles");
    for cycle in cycles {
        let _ = writeln!(
            out,
            "- {} ({}): {}/{} done ({}%)",
            cycle.cycle_id, cycle.title, cycle.done_items, cycle.total_items, cycle.completion_pct
        );
    }
}

fn append_drifted_section(out: &mut String, drifted_item_ids: &[String]) {
    if drifted_item_ids.is_empty() {
        return;
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "## Drifted Items");
    for id in drifted_item_ids {
        let _ = writeln!(out, "- {id}");
    }
}

fn truncate_utf8(mut text: String, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
    text
}

#[cfg(test)]
mod tests {
    use interlinked_core::PrefixedId;

    use super::*;
    use crate::ideas::PmError;
    use crate::work::{Cycle, SymbolLink, WorkItem};

    fn make_id(prefix: &str, ts: u64, byte: u8) -> Result<PrefixedId, PmError> {
        PrefixedId::from_parts(prefix, ts, [byte; 10])
            .map_err(|err| PmError::InvalidId(err.to_string()))
    }

    fn make_item(
        id: PrefixedId,
        title: &str,
        state: WorkItemState,
        cycle_id: Option<&str>,
        symbol_links: Vec<SymbolLink>,
    ) -> WorkItem {
        WorkItem {
            id,
            title: title.to_string(),
            state,
            cycle_id: cycle_id.map(str::to_string),
            module_id: None,
            goal_id: None,
            priority: 1,
            symbol_links,
        }
    }

    fn hex_of(byte: u8) -> String {
        format!("{byte:02x}").repeat(32)
    }

    fn build_populated_workspace() -> Result<(ProjectWorkspace, PrefixedId, PrefixedId), PmError> {
        let mut ws = ProjectWorkspace::new();
        let idea_raw = make_id("idea", 100, 1)?;
        let idea_promoted = make_id("idea", 200, 2)?;
        let wi_promoted = make_id("wi", 300, 3)?;

        ws.ideas.capture_idea(
            idea_raw,
            "Backlog concept",
            "Future work",
            vec!["pm".to_string()],
        )?;
        ws.ideas.capture_idea(
            idea_promoted.clone(),
            "Promoted task",
            "Moved to board",
            vec!["sprint".to_string()],
        )?;
        ws.promote_idea(&idea_promoted, wi_promoted.clone())?;

        ws.add_cycle(Cycle {
            id: "cyc-b".to_string(),
            name: "Wave W".to_string(),
            start_epoch: 100,
            end_epoch: 200,
        })?;
        ws.add_cycle(Cycle {
            id: "cyc-a".to_string(),
            name: "Wave V".to_string(),
            start_epoch: 10,
            end_epoch: 99,
        })?;

        let wi_hold = make_id("wi", 400, 4)?;
        let wi_working = make_id("wi", 500, 5)?;
        let wi_waiting = make_id("wi", 600, 6)?;
        let wi_merged = make_id("wi", 700, 7)?;
        let wi_closed = make_id("wi", 800, 8)?;

        ws.upsert_item(make_item(
            wi_hold,
            "Parked task",
            WorkItemState::OnHold,
            Some("cyc-a"),
            vec![SymbolLink {
                path: "src/a.rs".to_string(),
                symbol_name: "stable_fn".to_string(),
                contract_hash: [0xAA; 32],
            }],
        ))?;
        ws.upsert_item(make_item(
            wi_working.clone(),
            "Active task",
            WorkItemState::Working,
            Some("cyc-b"),
            vec![
                SymbolLink {
                    path: "src/b.rs".to_string(),
                    symbol_name: "Type::drifted".to_string(),
                    contract_hash: [0xBB; 32],
                },
                SymbolLink {
                    path: "src/b.rs".to_string(),
                    symbol_name: "Type::missing".to_string(),
                    contract_hash: [0xCC; 32],
                },
            ],
        ))?;
        ws.upsert_item(make_item(
            wi_waiting,
            "Waiting task",
            WorkItemState::Waiting {
                unblock_event: "Review".to_string(),
            },
            Some("cyc-b"),
            Vec::new(),
        ))?;
        ws.upsert_item(make_item(
            wi_merged,
            "Merged task",
            WorkItemState::Merged,
            Some("cyc-b"),
            Vec::new(),
        ))?;
        ws.upsert_item(make_item(
            wi_closed.clone(),
            "Closed task",
            WorkItemState::Closed,
            Some("cyc-a"),
            vec![SymbolLink {
                path: "src/c.rs".to_string(),
                symbol_name: "bad_hex_fn".to_string(),
                contract_hash: [0xDD; 32],
            }],
        ))?;

        ws.focus.push(wi_promoted)?;
        ws.focus.push(wi_working.clone())?;

        Ok((ws, wi_working, wi_closed))
    }

    #[test]
    fn empty_workspace_digest_defaults() {
        let ws = ProjectWorkspace::new();
        let digest = compute_sprint_digest(&ws, &BTreeMap::new());

        assert_eq!(digest.total_ideas, 0);
        assert_eq!(digest.promoted_ideas, 0);
        assert_eq!(digest.total_items, 0);
        assert_eq!(digest.focus_count, 0);
        assert_eq!(digest.focus_cap, MAX_FOCUS_WIP);
        assert!(digest.wip_compliant);
        assert_eq!(digest.completion_pct, 0);
        assert_eq!(digest.kanban, KanbanCounts::default());
        assert!(digest.drifted_item_ids.is_empty());
        assert!(digest.cycle_summaries.is_empty());
    }

    #[test]
    fn populated_workspace_digest_counts_cycles_and_drift() -> Result<(), PmError> {
        let (ws, wi_working, wi_closed) = build_populated_workspace()?;
        let mut hashes = BTreeMap::new();
        hashes.insert("src/a.rs::stable_fn".to_string(), hex_of(0xAA));
        hashes.insert("src/b.rs::Type::drifted".to_string(), hex_of(0x11));
        hashes.insert("src/c.rs::bad_hex_fn".to_string(), "not-hex".to_string());

        let digest = compute_sprint_digest(&ws, &hashes);
        assert_eq!(digest.total_ideas, 2);
        assert_eq!(digest.promoted_ideas, 1);
        assert_eq!(digest.total_items, 6);
        assert_eq!(digest.focus_count, 2);
        assert_eq!(digest.focus_cap, MAX_FOCUS_WIP);
        assert!(digest.wip_compliant);
        assert_eq!(digest.completion_pct, 33);
        assert_eq!(
            digest.kanban,
            KanbanCounts {
                backlog: 1,
                todo: 1,
                in_progress: 2,
                done: 2,
                cancelled: 0,
            }
        );

        let mut expected_drift = vec![wi_working.to_string(), wi_closed.to_string()];
        expected_drift.sort();
        assert_eq!(digest.drifted_item_ids, expected_drift);

        assert_eq!(
            digest.cycle_summaries,
            vec![
                CycleSummary {
                    cycle_id: "cyc-a".to_string(),
                    title: "Wave V".to_string(),
                    total_items: 2,
                    done_items: 1,
                    completion_pct: 50,
                },
                CycleSummary {
                    cycle_id: "cyc-b".to_string(),
                    title: "Wave W".to_string(),
                    total_items: 3,
                    done_items: 1,
                    completion_pct: 33,
                },
            ]
        );
        Ok(())
    }

    #[test]
    fn sprint_digest_json_exposes_expected_fields() -> Result<(), PmError> {
        let (ws, _, _) = build_populated_workspace()?;
        let digest = compute_sprint_digest(&ws, &BTreeMap::new());
        let json = sprint_digest_to_json(&digest);
        let obj = json
            .as_object()
            .ok_or_else(|| PmError::InvalidJson("digest must be an object".to_string()))?;

        assert_eq!(obj.get("total_ideas").and_then(JsonValue::as_i64), Some(2));
        assert_eq!(
            obj.get("promoted_ideas").and_then(JsonValue::as_i64),
            Some(1)
        );
        assert_eq!(obj.get("total_items").and_then(JsonValue::as_i64), Some(6));
        assert_eq!(obj.get("focus_count").and_then(JsonValue::as_i64), Some(2));
        assert_eq!(
            obj.get("focus_cap").and_then(JsonValue::as_i64),
            Some(i64::try_from(MAX_FOCUS_WIP).unwrap_or(3))
        );
        assert_eq!(
            obj.get("wip_compliant").and_then(JsonValue::as_bool),
            Some(true)
        );
        assert_eq!(
            obj.get("completion_pct").and_then(JsonValue::as_i64),
            Some(33)
        );

        let kanban = obj
            .get("kanban")
            .and_then(JsonValue::as_object)
            .ok_or_else(|| PmError::InvalidJson("kanban must be an object".to_string()))?;
        assert_eq!(kanban.get("backlog").and_then(JsonValue::as_i64), Some(1));
        assert_eq!(kanban.get("todo").and_then(JsonValue::as_i64), Some(1));
        assert_eq!(
            kanban.get("in_progress").and_then(JsonValue::as_i64),
            Some(2)
        );
        assert_eq!(kanban.get("done").and_then(JsonValue::as_i64), Some(2));
        assert_eq!(kanban.get("cancelled").and_then(JsonValue::as_i64), Some(0));

        let cycles = obj
            .get("cycle_summaries")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| PmError::InvalidJson("cycle_summaries must be an array".to_string()))?;
        assert_eq!(cycles.len(), 2);
        let drift = obj
            .get("drifted_item_ids")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| PmError::InvalidJson("drifted_item_ids must be an array".to_string()))?;
        assert_eq!(drift.len(), 3);
        Ok(())
    }

    #[test]
    fn render_markdown_truncates_on_utf8_boundary() {
        let digest = SprintDigest {
            total_ideas: 1,
            promoted_ideas: 1,
            total_items: 1,
            focus_count: 1,
            focus_cap: MAX_FOCUS_WIP,
            wip_compliant: true,
            completion_pct: 100,
            kanban: KanbanCounts {
                backlog: 0,
                todo: 0,
                in_progress: 0,
                done: 1,
                cancelled: 0,
            },
            drifted_item_ids: vec!["wi_drift".to_string()],
            cycle_summaries: vec![CycleSummary {
                cycle_id: "cyc-1".to_string(),
                title: "Sovereign 🚀✨".to_string(),
                total_items: 1,
                done_items: 1,
                completion_pct: 100,
            }],
        };

        let full = render_sprint_digest_markdown(&digest, 4096);
        assert!(full.contains("# Sprint Digest"));
        assert!(full.contains("Sovereign 🚀✨"));
        assert!(full.contains("## Drifted Items"));

        let emoji_start = full.find('🚀').unwrap_or(0);
        let mid_emoji = emoji_start + 2;
        let truncated = render_sprint_digest_markdown(&digest, mid_emoji);
        assert!(truncated.len() <= mid_emoji);
        assert_eq!(truncated.len(), emoji_start);
        assert!(truncated.ends_with("Sovereign "));

        assert!(render_sprint_digest_markdown(&digest, 0).is_empty());
        assert_eq!(render_sprint_digest_markdown(&digest, full.len()), full);
    }
}
