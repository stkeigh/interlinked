//! Declarative diff-hunk preview and commit-draft editor overlay for `SpaceVcs` (`2: Drongo`).

use mia_ui::{BoxSpec, Sizing, UiBuilder, VisualStyle};

use super::overlays::{OverlayBuildCtx, sanitize_ascii_line, single_line_row};

const MAX_RENDERED_PREVIEW_LINES: usize = 6;
const DRAFT_BYTE_BUDGET: usize = 256;

const COLOR_HEADER: u32 = 0x8B93_A7FF;
const COLOR_MUTED: u32 = 0x6E73_8DFF;
const COLOR_ADDED: u32 = 0x98C3_79FF;
const COLOR_REMOVED: u32 = 0xE06C_75FF;
const COLOR_HUNK_CYAN: u32 = 0x56B6_C2FF;
const COLOR_CONTEXT: u32 = 0xCAD3_F5FF;
const COLOR_DRAFT_TEXT: u32 = 0xD6D9_E0FF;
const COLOR_DRAFT_BG: u32 = 0x1418_20FF;
const COLOR_BORDER_FOCUSED: u32 = 0x8AAD_F4FF;
const COLOR_BORDER_UNFOCUSED: u32 = 0x2F36_48FF;

/// Renders the `DIFF HUNKS` preview and bordered `COMMIT DRAFT` editor inside the right-hand
/// `2: Drongo` commit panel.
pub(super) fn emit_vcs_diff_and_draft_sections(
    ui: &mut UiBuilder<'_>,
    ctx: &OverlayBuildCtx<'_>,
    max_chars: usize,
) {
    emit_diff_hunks_section(ui, ctx, max_chars);
    ui.spacer();
    emit_commit_draft_section(ui, ctx, max_chars);
}

fn emit_diff_hunks_section(ui: &mut UiBuilder<'_>, ctx: &OverlayBuildCtx<'_>, max_chars: usize) {
    single_line_row(ui, 15.0, "DIFF HUNKS", 11.0, COLOR_HEADER);
    let summary = sanitize_ascii_line(&ctx.vcs_diff_panel.summary_line(), max_chars);
    let summary_color = if ctx.vcs_diff_panel.hunks.is_empty() {
        COLOR_MUTED
    } else {
        COLOR_HUNK_CYAN
    };
    single_line_row(ui, 15.0, &summary, 10.5, summary_color);

    let Some(hunk) = ctx.vcs_diff_panel.selected() else {
        single_line_row(ui, 15.0, "  (no diff hunks loaded)", 10.5, COLOR_MUTED);
        return;
    };

    let header_raw = format!(
        "{} @@ -{} +{} (+{}/-{})",
        hunk.file_path, hunk.old_start, hunk.new_start, hunk.added, hunk.removed
    );
    let header_line = sanitize_ascii_line(&header_raw, max_chars);
    single_line_row(ui, 15.0, &header_line, 10.5, COLOR_HUNK_CYAN);

    for raw_line in hunk.preview_lines.iter().take(MAX_RENDERED_PREVIEW_LINES) {
        let color = diff_line_color(raw_line);
        let line = sanitize_ascii_line(raw_line, max_chars);
        single_line_row(ui, 14.0, &line, 10.5, color);
    }
}

fn diff_line_color(line: &str) -> u32 {
    if line.starts_with("@@") {
        COLOR_HUNK_CYAN
    } else if line.starts_with('+') {
        COLOR_ADDED
    } else if line.starts_with('-') {
        COLOR_REMOVED
    } else {
        COLOR_CONTEXT
    }
}

fn emit_commit_draft_section(ui: &mut UiBuilder<'_>, ctx: &OverlayBuildCtx<'_>, max_chars: usize) {
    let focused = ctx.vcs_commit_draft_focused;
    let draft = ctx.vcs_commit_draft;
    let header_color = if focused {
        COLOR_BORDER_FOCUSED
    } else {
        COLOR_HEADER
    };
    let header = sanitize_ascii_line(
        &format!("COMMIT DRAFT ({}/{DRAFT_BYTE_BUDGET})", draft.len()),
        max_chars,
    );
    single_line_row(ui, 15.0, &header, 11.0, header_color);

    let border_color = if focused {
        COLOR_BORDER_FOCUSED
    } else {
        COLOR_BORDER_UNFOCUSED
    };
    let inner_chars = max_chars.saturating_sub(2).max(8);
    let (display_text, text_color) = format_draft_display(draft, focused, inner_chars);
    let vis = VisualStyle::solid(COLOR_DRAFT_BG)
        .radius(4.0)
        .border(1.0, border_color);

    ui.panel(
        "vcs_commit_draft_box",
        (
            BoxSpec::row()
                .fill_x()
                .with_height(Sizing::Fixed(24.0))
                .pad_xy(6.0, 2.0)
                .align_center()
                .clipped(true, true),
            vis,
        ),
        |ui| {
            ui.label_styled(&display_text, 11.0, text_color);
        },
    );
}

fn format_draft_display(draft: &str, focused: bool, inner_chars: usize) -> (String, u32) {
    if focused {
        let with_cursor = format!("{draft}|");
        let text = sanitize_ascii_line(&with_cursor, inner_chars);
        (text, 0xFFFF_FFFF)
    } else if draft.is_empty() {
        let placeholder =
            sanitize_ascii_line("[Press 'c' to edit draft | Enter commit]", inner_chars);
        (placeholder, COLOR_MUTED)
    } else {
        (sanitize_ascii_line(draft, inner_chars), COLOR_DRAFT_TEXT)
    }
}
