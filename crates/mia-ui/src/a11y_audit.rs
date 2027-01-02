//! Ring-1 Sans-I/O accessibility auditor and deterministic screen-reader focus formatter.

use crate::soa::{A11yRole, INVALID_SLOT, NodeId, NodePayload, UiSoaSlabs, interaction_bits};

/// Maximum pairwise interactive-sibling overlap comparisons performed by [`audit_ui_accessibility`].
pub const MAX_A11Y_OVERLAP_CHECKS: usize = 512;

/// Classification of an accessibility defect discovered in [`UiSoaSlabs`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum A11yIssueKind {
    /// Interactive node has no non-whitespace label text.
    MissingLabel,
    /// Interactive node resolved to a zero-width or zero-height physical layout rect.
    ZeroAreaInteractive,
    /// Focusable node cannot be reached via [`crate::soa::FocusGraphSlab`] Tab traversal.
    UnreachableFocusable,
    /// Two interactive sibling nodes have overlapping positive-area physical rects.
    OverlappingInteractivePair,
}

/// Single finding emitted by [`audit_ui_accessibility`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct A11yIssue {
    /// Category of accessibility defect.
    pub kind: A11yIssueKind,
    /// SoA slot index of the offending (or first overlapping) node.
    pub node_slot: usize,
    /// Human-readable diagnostic description.
    pub detail: String,
}

/// Summary report returned by [`audit_ui_accessibility`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct A11yAuditReport {
    /// Total active (allocated and visible) nodes scanned.
    pub total_nodes: usize,
    /// Active enabled interactive nodes scanned.
    pub interactive_nodes: usize,
    /// Active enabled focusable nodes scanned.
    pub focusable_nodes: usize,
    /// Total number of findings (`issues.len()`).
    pub issue_count: usize,
    /// `true` when zero issues were recorded.
    pub passed: bool,
    /// Ordered list of accessibility findings.
    pub issues: Vec<A11yIssue>,
}

const fn role_name(role: A11yRole) -> &'static str {
    match role {
        A11yRole::Container => "container",
        A11yRole::Label => "label",
        A11yRole::Button => "button",
        A11yRole::TextInput => "text_input",
        A11yRole::ScrollRegion => "scroll_region",
    }
}

const fn is_interactive_role(role: A11yRole) -> bool {
    matches!(role, A11yRole::Button | A11yRole::TextInput)
}

fn active_node_id(slabs: &UiSoaSlabs, slot: usize) -> Option<NodeId> {
    let slot_u32 = u32::try_from(slot).ok()?;
    let node_id = slabs.node_id_at(slot_u32)?;
    let visible = slabs.box_spec.get(slot).is_some_and(|spec| spec.visible);
    visible.then_some(node_id)
}

fn extract_node_label(slabs: &UiSoaSlabs, slot: usize) -> &str {
    match slabs.payload.get(slot).copied() {
        Some(NodePayload::TextRun(run_id)) => {
            let bytes = slabs.text.run_bytes(run_id);
            std::str::from_utf8(bytes).unwrap_or("").trim()
        }
        _ => "",
    }
}

const fn has_positive_area(rect: [i32; 4]) -> bool {
    rect[2] > 0 && rect[3] > 0
}

fn rects_overlap(a: [i32; 4], b: [i32; 4]) -> bool {
    if !has_positive_area(a) || !has_positive_area(b) {
        return false;
    }
    let ax1 = i64::from(a[0]) + i64::from(a[2]);
    let ay1 = i64::from(a[1]) + i64::from(a[3]);
    let bx1 = i64::from(b[0]) + i64::from(b[2]);
    let by1 = i64::from(b[1]) + i64::from(b[3]);
    i64::from(a[0]) < bx1 && i64::from(b[0]) < ax1 && i64::from(a[1]) < by1 && i64::from(b[1]) < ay1
}

fn check_focus_reachability(
    slabs: &UiSoaSlabs,
    node_id: NodeId,
    slot: usize,
    issues: &mut Vec<A11yIssue>,
) {
    let trap = slabs.focus.modal_trap_scope();
    let Some(entry) = slabs
        .focus
        .entries()
        .iter()
        .find(|entry| entry.node == node_id)
    else {
        issues.push(A11yIssue {
            kind: A11yIssueKind::UnreachableFocusable,
            node_slot: slot,
            detail: format!("focusable node slot {slot} is missing from focus graph"),
        });
        return;
    };
    if let Some(trap_scope) = trap
        && entry.scope_id != trap_scope
    {
        issues.push(A11yIssue {
            kind: A11yIssueKind::UnreachableFocusable,
            node_slot: slot,
            detail: format!(
                "focusable node slot {slot} in scope {} is blocked by modal trap scope {trap_scope}",
                entry.scope_id
            ),
        });
    }
}

fn audit_single_node(
    slabs: &UiSoaSlabs,
    slot: usize,
    node_id: NodeId,
    interactive_by_parent: &mut Vec<(u32, usize)>,
    issues: &mut Vec<A11yIssue>,
) -> (bool, bool) {
    let role = slabs
        .a11y
        .roles
        .get(slot)
        .copied()
        .unwrap_or(A11yRole::Container);
    let inter = slabs.interaction.get(slot).copied().unwrap_or(0);
    if (inter & interaction_bits::DISABLED) != 0 {
        return (false, false);
    }

    let has_sense = (inter
        & (interaction_bits::SENSE_CLICK
            | interaction_bits::SENSE_DRAG
            | interaction_bits::SENSE_FOCUS))
        != 0;
    let is_interactive = is_interactive_role(role) || has_sense;
    let is_focusable = (inter & interaction_bits::SENSE_FOCUS) != 0;

    if is_interactive {
        let label = extract_node_label(slabs, slot);
        if label.is_empty() {
            issues.push(A11yIssue {
                kind: A11yIssueKind::MissingLabel,
                node_slot: slot,
                detail: format!(
                    "{} node slot {slot} is missing a non-empty label",
                    role_name(role)
                ),
            });
        }
        let rect = slabs.physical_rect.get(slot).copied().unwrap_or([0; 4]);
        if !has_positive_area(rect) {
            issues.push(A11yIssue {
                kind: A11yIssueKind::ZeroAreaInteractive,
                node_slot: slot,
                detail: format!(
                    "{} node slot {slot} has non-positive physical bounds [{}, {}, {}, {}]",
                    role_name(role),
                    rect[0],
                    rect[1],
                    rect[2],
                    rect[3]
                ),
            });
        }
        let parent = slabs
            .tree_links
            .get(slot)
            .map_or(INVALID_SLOT, |l| l.parent);
        if parent != INVALID_SLOT {
            interactive_by_parent.push((parent, slot));
        }
    }

    if is_focusable {
        check_focus_reachability(slabs, node_id, slot, issues);
    }
    (is_interactive, is_focusable)
}

fn check_sibling_overlaps(
    slabs: &UiSoaSlabs,
    interactive_by_parent: &mut [(u32, usize)],
    issues: &mut Vec<A11yIssue>,
) {
    interactive_by_parent.sort_unstable();
    let mut checks = 0usize;
    let mut start = 0usize;
    let len = interactive_by_parent.len();

    while start < len && checks < MAX_A11Y_OVERLAP_CHECKS {
        let parent = interactive_by_parent[start].0;
        let mut end = start + 1;
        while end < len && interactive_by_parent[end].0 == parent {
            end += 1;
        }
        let group = &interactive_by_parent[start..end];
        checks = check_group_overlaps(slabs, group, checks, issues);
        start = end;
    }
}

fn check_group_overlaps(
    slabs: &UiSoaSlabs,
    group: &[(u32, usize)],
    mut checks: usize,
    issues: &mut Vec<A11yIssue>,
) -> usize {
    for i in 0..group.len() {
        let slot_a = group[i].1;
        let rect_a = slabs.physical_rect.get(slot_a).copied().unwrap_or([0; 4]);
        for &(_, slot_b) in group.iter().skip(i + 1) {
            if checks >= MAX_A11Y_OVERLAP_CHECKS {
                return checks;
            }
            checks += 1;
            let rect_b = slabs.physical_rect.get(slot_b).copied().unwrap_or([0; 4]);
            if rects_overlap(rect_a, rect_b) {
                issues.push(A11yIssue {
                    kind: A11yIssueKind::OverlappingInteractivePair,
                    node_slot: slot_a,
                    detail: format!("interactive sibling slot {slot_a} overlaps slot {slot_b}"),
                });
            }
        }
    }
    checks
}

/// Audits all active nodes in `slabs` for missing labels, zero-area interactive bounds,
/// unreachable focusable nodes, and overlapping interactive sibling rects (bounded by
/// [`MAX_A11Y_OVERLAP_CHECKS`]).
#[must_use]
pub fn audit_ui_accessibility(slabs: &UiSoaSlabs) -> A11yAuditReport {
    let mut total_nodes = 0usize;
    let mut interactive_nodes = 0usize;
    let mut focusable_nodes = 0usize;
    let mut issues = Vec::new();
    let mut interactive_by_parent = Vec::new();

    for slot in 0..slabs.capacity() {
        let Some(node_id) = active_node_id(slabs, slot) else {
            continue;
        };
        total_nodes += 1;
        let (is_interactive, is_focusable) = audit_single_node(
            slabs,
            slot,
            node_id,
            &mut interactive_by_parent,
            &mut issues,
        );
        if is_interactive {
            interactive_nodes += 1;
        }
        if is_focusable {
            focusable_nodes += 1;
        }
    }

    check_sibling_overlaps(slabs, &mut interactive_by_parent, &mut issues);
    let issue_count = issues.len();
    A11yAuditReport {
        total_nodes,
        interactive_nodes,
        focusable_nodes,
        issue_count,
        passed: issue_count == 0,
        issues,
    }
}

/// Formats a deterministic screen-reader focus announcement `"<role>: <label>"` for an active
/// slot, or returns `None` when `slot` is unallocated or hidden.
#[must_use]
pub fn format_focus_announcement(slabs: &UiSoaSlabs, slot: usize) -> Option<String> {
    let _node_id = active_node_id(slabs, slot)?;
    let role = slabs
        .a11y
        .roles
        .get(slot)
        .copied()
        .unwrap_or(A11yRole::Container);
    let label = extract_node_label(slabs, slot);
    let label_text = if label.is_empty() { "unlabeled" } else { label };
    Some(format!("{}: {}", role_name(role), label_text))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::builder::UiEngine;
    use crate::soa::{FocusNode, Style};

    #[test]
    fn clean_accessible_ui_passes_audit() {
        let mut engine = UiEngine::new();
        let mut search = String::from("filter");
        let _out = engine.build_frame([320, 120], 1.0, |ui| {
            ui.col(Style::fill().gap(8.0).pad(8.0), |ui| {
                ui.label("Toolbar");
                let _ = ui.button("Apply");
                let _ = ui.text_input("search", &mut search);
            });
        });

        let report = audit_ui_accessibility(engine.slabs());
        assert!(report.passed, "expected clean UI, got {:?}", report.issues);
        assert_eq!(report.issue_count, 0);
        assert_eq!(report.interactive_nodes, 2);
        assert_eq!(report.focusable_nodes, 2);
        assert!(report.total_nodes >= 4);
    }

    #[test]
    fn unlabeled_interactive_node_reports_missing_label() {
        let mut engine = UiEngine::new();
        let mut empty_buf = String::new();
        let mut input_slot = 0usize;
        let _out = engine.build_frame([320, 120], 1.0, |ui| {
            ui.row(Style::fill().gap(8.0), |ui| {
                let _ = ui.button("   ");
                let resp = ui.text_input("empty", &mut empty_buf);
                input_slot = resp.widget.node_id.slot();
            });
        });

        let report = audit_ui_accessibility(engine.slabs());
        assert!(!report.passed);
        let missing_count = report
            .issues
            .iter()
            .filter(|i| i.kind == A11yIssueKind::MissingLabel)
            .count();
        assert_eq!(missing_count, 2);
        assert_eq!(
            format_focus_announcement(engine.slabs(), input_slot),
            Some("text_input: unlabeled".to_string())
        );
    }

    #[test]
    fn zero_area_interactive_node_reports_issue() {
        let mut engine = UiEngine::new();
        let mut btn_slot = 0usize;
        let _out = engine.build_frame([320, 120], 1.0, |ui| {
            ui.row(Style::fill(), |ui| {
                btn_slot = ui.button("Save").node_id.slot();
            });
        });
        engine.slabs_mut().physical_rect[btn_slot] = [10, 10, 0, 24];

        let report = audit_ui_accessibility(engine.slabs());
        assert!(!report.passed);
        assert!(
            report.issues.iter().any(|i| {
                i.kind == A11yIssueKind::ZeroAreaInteractive && i.node_slot == btn_slot
            })
        );
    }

    #[test]
    fn overlapping_interactive_siblings_report_issue() {
        let mut engine = UiEngine::new();
        let mut btn_a = 0usize;
        let mut btn_b = 0usize;
        let _out = engine.build_frame([320, 120], 1.0, |ui| {
            ui.row(Style::fill().gap(8.0), |ui| {
                btn_a = ui.button("First").node_id.slot();
                btn_b = ui.button("Second").node_id.slot();
            });
        });
        engine.slabs_mut().physical_rect[btn_a] = [0, 0, 80, 30];
        engine.slabs_mut().physical_rect[btn_b] = [40, 10, 80, 30];

        let report = audit_ui_accessibility(engine.slabs());
        assert!(!report.passed);
        assert!(report.issues.iter().any(|i| {
            i.kind == A11yIssueKind::OverlappingInteractivePair && i.node_slot == btn_a
        }));
    }

    #[test]
    fn unreachable_focusable_node_reports_issue() {
        let mut engine = UiEngine::new();
        let mut btn_slot = 0usize;
        let mut modal_id = NodeId::ROOT_FALLBACK;
        let _out = engine.build_frame([320, 120], 1.0, |ui| {
            ui.row(Style::fill().gap(8.0), |ui| {
                btn_slot = ui.button("Outside").node_id.slot();
                modal_id = ui.button("Modal").node_id;
            });
        });

        engine.slabs_mut().focus.register(FocusNode {
            node: modal_id,
            scope_id: 7,
            is_modal_trap: true,
            bounds_px: [0, 0, 64, 24],
        });
        let report = audit_ui_accessibility(engine.slabs());
        assert!(!report.passed);
        assert!(
            report.issues.iter().any(|i| {
                i.kind == A11yIssueKind::UnreachableFocusable && i.node_slot == btn_slot
            })
        );
    }

    #[test]
    fn focus_missing_from_graph_reports_unreachable() {
        let mut engine = UiEngine::new();
        let mut btn_slot = 0usize;
        let _out = engine.build_frame([320, 120], 1.0, |ui| {
            ui.row(Style::fill(), |ui| {
                btn_slot = ui.button("Orphan").node_id.slot();
            });
        });
        engine.slabs_mut().focus.begin_frame();

        let report = audit_ui_accessibility(engine.slabs());
        assert!(!report.passed);
        assert!(
            report.issues.iter().any(|i| {
                i.kind == A11yIssueKind::UnreachableFocusable && i.node_slot == btn_slot
            })
        );
    }

    #[test]
    fn format_focus_announcement_is_deterministic_and_skips_inactive_slots() {
        let mut engine = UiEngine::new();
        let mut btn_slot = 0usize;
        let _out = engine.build_frame([320, 120], 1.0, |ui| {
            ui.row(Style::fill(), |ui| {
                btn_slot = ui.button("Render##primary").node_id.slot();
            });
        });

        let first = format_focus_announcement(engine.slabs(), btn_slot);
        let second = format_focus_announcement(engine.slabs(), btn_slot);
        assert_eq!(first, Some("button: Render".to_string()));
        assert_eq!(first, second);
        assert_eq!(format_focus_announcement(engine.slabs(), 9_999), None);
        assert_eq!(
            format_focus_announcement(engine.slabs(), engine.slabs().capacity() - 1),
            None
        );
    }

    #[test]
    fn overlap_checks_are_bounded_by_max_constant() {
        let mut engine = UiEngine::new();
        let mut slots = Vec::with_capacity(40);
        let _out = engine.build_frame([800, 600], 1.0, |ui| {
            ui.row(Style::fill(), |ui| {
                for i in 0..40 {
                    let resp = ui.button(&format!("B{i}"));
                    slots.push(resp.node_id.slot());
                }
            });
        });
        for slot in slots {
            engine.slabs_mut().physical_rect[slot] = [0, 0, 50, 30];
        }

        let report = audit_ui_accessibility(engine.slabs());
        let overlap_issues = report
            .issues
            .iter()
            .filter(|i| i.kind == A11yIssueKind::OverlappingInteractivePair)
            .count();
        assert_eq!(overlap_issues, MAX_A11Y_OVERLAP_CHECKS);
    }
}
