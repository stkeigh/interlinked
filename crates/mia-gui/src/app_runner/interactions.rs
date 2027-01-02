//! Interactive keyboard and pointer handlers for `SpaceCommandCentre`, `SpaceVcs`,
//! and `SpaceCreative` on [`WorkstationApp`].

use std::time::{SystemTime, UNIX_EPOCH};

use interlinked_core::PrefixedId;
use interlinked_core::prefixed_id::MAX_TIMESTAMP_MS;
use interlinked_pm::{MAX_FOCUS_WIP, PmError};
use mia_gpu::{KeyCode, ModifiersState};

use super::{PendingVcsAction, WorkstationApp};
use crate::planar_mesh::{AreaId, RegionSlot, SpaceKind};
use crate::rna_notifier::{Notifier, NotifierAction, NotifierMask};
use crate::space_creative::{CreativeExportArtifact, CreativeExportKind};

impl WorkstationApp {
    /// Promotes the newest unpromoted idea in [`Self::command_controller`] to a
    /// [`interlinked_pm::WorkItem`], emits [`NotifierMask::ND_COMMAND_CENTRE`],
    /// and updates [`Self::status_banner`].
    pub fn promote_latest_command_idea(&mut self) -> Result<PrefixedId, PmError> {
        let latest_unpromoted = self
            .command_controller
            .workspace()
            .ideas
            .ideas()
            .iter()
            .rev()
            .find(|(_, card)| card.promoted_work_item.is_none())
            .map(|(id, _)| id.clone());
        let Some(idea_id) = latest_unpromoted else {
            return Err(PmError::IdeaNotFound);
        };
        let work_id = self
            .command_controller
            .promote_idea(&idea_id, current_timestamp_ms())?;
        self.mark_pm_dirty();
        self.shell.emit_notifier(Notifier {
            mask: NotifierMask::ND_COMMAND_CENTRE,
            action: NotifierAction::Edited,
            target: None,
        });
        self.status_banner = format!(
            "Promoted {} -> {}",
            idea_id.redact_for_log(),
            work_id.redact_for_log()
        );
        self.overlay_dirty = true;
        Ok(work_id)
    }

    /// Toggles focus on the newest work item in [`Self::command_controller`]
    /// (honoring [`MAX_FOCUS_WIP`]), emits [`NotifierMask::ND_COMMAND_CENTRE`],
    /// and updates [`Self::status_banner`].
    pub fn toggle_latest_command_focus(&mut self) -> Result<(PrefixedId, bool), PmError> {
        let latest_wi = self
            .command_controller
            .workspace()
            .items
            .keys()
            .next_back()
            .cloned();
        let Some(wi_id) = latest_wi else {
            return Err(PmError::WorkItemNotFound);
        };
        let focused = self.toggle_command_focus_item(&wi_id)?;
        self.mark_pm_dirty();
        let wip = self.command_controller.workspace().focus.len();
        let verb = if focused { "Focused" } else { "Unfocused" };
        self.status_banner = format!(
            "{verb} {} (Focus WIP {wip}/{MAX_FOCUS_WIP})",
            wi_id.redact_for_log()
        );
        Ok((wi_id, focused))
    }

    /// Drains and returns the most recently queued [`PendingVcsAction`] for host execution.
    pub fn take_pending_vcs_action(&mut self) -> Option<PendingVcsAction> {
        self.pending_vcs_action.take()
    }

    /// Queues a [`PendingVcsAction::CommitStaged`] when at least one file is staged in
    /// [`Self::vcs_staged`] and `message` has non-empty trimmed content.
    pub fn queue_vcs_commit(&mut self, message: &str) -> bool {
        let trimmed = message.trim();
        if self.vcs_staged.is_empty() {
            self.status_banner = "VCS commit skipped (no staged files)".to_owned();
            self.overlay_dirty = true;
            return false;
        }
        if trimmed.is_empty() {
            self.status_banner = "VCS commit skipped (empty commit message)".to_owned();
            self.overlay_dirty = true;
            return false;
        }
        let commit_msg = trimmed.to_owned();
        self.pending_vcs_action = Some(PendingVcsAction::CommitStaged {
            message: commit_msg.clone(),
        });
        self.status_banner = format!(
            "Queued VCS commit ({} staged): {commit_msg}",
            self.vcs_staged.len()
        );
        self.shell.emit_notifier(Notifier {
            mask: NotifierMask::ND_VCS,
            action: NotifierAction::PropertyMutated,
            target: None,
        });
        self.overlay_dirty = true;
        true
    }

    /// Moves the top entry from [`Self::vcs_unstaged`] into [`Self::vcs_staged`]
    /// (returning `Some((path, true))`), or when `vcs_unstaged` is empty moves
    /// the top entry from [`Self::vcs_staged`] back into [`Self::vcs_unstaged`]
    /// (returning `Some((path, false))`), queues the corresponding [`PendingVcsAction`],
    /// emits [`NotifierMask::ND_VCS`], and marks the overlay dirty.
    pub fn toggle_top_vcs_stage(&mut self) -> Option<(String, bool)> {
        let toggled = if !self.vcs_unstaged.is_empty() {
            let path = self.vcs_unstaged.remove(0);
            self.vcs_staged.push(path.clone());
            Some((path, true))
        } else if !self.vcs_staged.is_empty() {
            let path = self.vcs_staged.remove(0);
            self.vcs_unstaged.push(path.clone());
            Some((path, false))
        } else {
            None
        };

        if let Some((ref path, staged)) = toggled {
            self.pending_vcs_action = Some(if staged {
                PendingVcsAction::StagePath(path.clone())
            } else {
                PendingVcsAction::UnstagePath(path.clone())
            });
            let verb = if staged { "Staged" } else { "Unstaged" };
            self.status_banner = format!(
                "{verb} {path} (staged: {}, unstaged: {})",
                self.vcs_staged.len(),
                self.vcs_unstaged.len()
            );
            self.shell.emit_notifier(Notifier {
                mask: NotifierMask::ND_VCS,
                action: NotifierAction::PropertyMutated,
                target: None,
            });
            self.overlay_dirty = true;
        } else {
            self.status_banner = "VCS working tree clean (nothing to stage)".to_owned();
            self.overlay_dirty = true;
        }

        toggled
    }

    /// Advances (`forward = true`) or rewinds (`forward = false`) the active diff hunk in
    /// [`Self::vcs_diff_panel`], updates [`Self::status_banner`], emits [`NotifierMask::ND_VCS`],
    /// and marks the overlay dirty.
    pub fn cycle_vcs_diff_hunk(&mut self, forward: bool) -> Option<usize> {
        let next_idx = if forward {
            self.vcs_diff_panel.select_next()
        } else {
            self.vcs_diff_panel.select_prev()
        };
        if let Some(idx) = next_idx
            && let Some(sel) = self.vcs_diff_panel.selected()
        {
            self.status_banner = format!(
                "Diff hunk {}/{}: {} @@ -{} +{} (+{}/-{})",
                idx + 1,
                self.vcs_diff_panel.hunks.len(),
                sel.file_path,
                sel.old_start,
                sel.new_start,
                sel.added,
                sel.removed
            );
        } else {
            self.status_banner = "No worktree diff hunks".to_owned();
        }
        self.shell.emit_notifier(Notifier {
            mask: NotifierMask::ND_VCS,
            action: NotifierAction::PropertyMutated,
            target: None,
        });
        self.overlay_dirty = true;
        next_idx
    }

    /// Sanitizes and stores [`Self::vcs_commit_draft`] by stripping control characters,
    /// trimming surrounding whitespace, and truncating cleanly at a UTF-8 char boundary
    /// to at most `256` bytes.
    pub fn set_vcs_commit_draft(&mut self, draft: &str) -> String {
        let stripped: String = draft.chars().filter(|c| !c.is_control()).collect();
        let trimmed = stripped.trim();
        let mut cut = trimmed.len().min(256);
        while cut > 0 && !trimmed.is_char_boundary(cut) {
            cut -= 1;
        }
        let sanitized = trimmed[..cut].to_owned();
        self.vcs_commit_draft.clone_from(&sanitized);
        self.overlay_dirty = true;
        sanitized
    }

    /// Sets focus state for the inline `2: Drongo` commit-draft editor overlay.
    pub fn focus_vcs_commit_draft(&mut self, focused: bool) {
        self.vcs_commit_draft_focused = focused;
        self.status_banner = if focused {
            "VCS commit draft focused (Enter commit | Esc cancel)".to_owned()
        } else {
            "VCS commit draft unfocused".to_owned()
        };
        self.overlay_dirty = true;
    }

    /// Appends `text` to [`Self::vcs_commit_draft`], stripping control characters and capping
    /// the total draft at 256 UTF-8 bytes on a valid char boundary.
    pub fn append_vcs_commit_draft_text(&mut self, text: &str) {
        let mut changed = false;
        for ch in text.chars().filter(|c| !c.is_control()) {
            if self.vcs_commit_draft.len() + ch.len_utf8() > 256 {
                break;
            }
            self.vcs_commit_draft.push(ch);
            changed = true;
        }
        if changed {
            self.overlay_dirty = true;
        }
    }

    /// Removes the last Unicode scalar value from [`Self::vcs_commit_draft`].
    pub fn backspace_vcs_commit_draft(&mut self) {
        if self.vcs_commit_draft.pop().is_some() {
            self.overlay_dirty = true;
        }
    }

    /// Submits [`Self::vcs_commit_draft`] as a staged commit via [`Self::queue_vcs_commit`],
    /// clearing the draft and focus on success.
    pub fn submit_vcs_commit_draft(&mut self) -> bool {
        let draft = self.vcs_commit_draft.clone();
        if self.queue_vcs_commit(&draft) {
            self.vcs_commit_draft.clear();
            self.vcs_commit_draft_focused = false;
            return true;
        }
        false
    }

    /// Handles unmodified keyboard navigation and commit-draft control keys in `SpaceKind::Vcs`.
    /// Printable characters while focused arrive via `WindowEvent::TextInput` (`on_text_input`).
    pub(super) fn handle_vcs_key(&mut self, code: KeyCode, _shift: bool) -> bool {
        if self.vcs_commit_draft_focused {
            match code {
                KeyCode::Backspace => self.backspace_vcs_commit_draft(),
                KeyCode::Enter => {
                    let _ = self.submit_vcs_commit_draft();
                }
                _ => {}
            }
            return true;
        }
        match code {
            KeyCode::Down | KeyCode::Char('n' | 'N' | ']') => {
                let _ = self.cycle_vcs_diff_hunk(true);
                true
            }
            KeyCode::Up | KeyCode::Char('p' | 'P' | '[') => {
                let _ = self.cycle_vcs_diff_hunk(false);
                true
            }
            KeyCode::Char('c' | 'C' | 'i' | 'I') => {
                self.focus_vcs_commit_draft(true);
                true
            }
            _ => false,
        }
    }

    /// Triggers a deterministic pure Sans-I/O export (`PNG`, `SVG`, `DXF R12`, or `WAV PCM16`) of
    /// the active `SpaceCreative` viewport, caches the cloned artifact in
    /// [`Self::last_creative_export`], emits [`NotifierMask::ND_CREATIVE`], and updates
    /// [`Self::status_banner`].
    pub fn trigger_creative_export(
        &mut self,
        kind: CreativeExportKind,
    ) -> Result<CreativeExportArtifact, String> {
        let result = match kind {
            CreativeExportKind::Png => self
                .shell
                .creative
                .export_png_rgba(256, 256)
                .map_err(|e| e.to_string()),
            CreativeExportKind::Svg => self
                .shell
                .creative
                .export_svg_document(256, 256)
                .map_err(|e| e.to_string()),
            CreativeExportKind::Dxf => self.shell.creative.export_dxf_r12(),
            CreativeExportKind::Wav => self.shell.creative.export_wav_pcm16(44_100, 100),
        };
        match result {
            Ok(artifact) => {
                self.status_banner = format!("Exported {}", artifact.summary);
                self.last_creative_export = Some(artifact.clone());
                self.shell.emit_notifier(Notifier {
                    mask: NotifierMask::ND_CREATIVE,
                    action: NotifierAction::Saved,
                    target: None,
                });
                self.overlay_dirty = true;
                Ok(artifact)
            }
            Err(err) => {
                self.status_banner = format!("Studio export failed: {err}");
                self.overlay_dirty = true;
                Err(err)
            }
        }
    }

    /// Drains and returns the most recent [`CreativeExportArtifact`] produced in `SpaceCreative`.
    pub fn take_last_creative_export(&mut self) -> Option<CreativeExportArtifact> {
        self.last_creative_export.take()
    }

    pub(super) fn try_handle_space_ctrl_chord(
        &mut self,
        code: KeyCode,
        modifiers: ModifiersState,
    ) -> bool {
        if self.show_quick_ask_hud || !modifiers.ctrl || modifiers.alt {
            return false;
        }
        match self.focused_space() {
            SpaceKind::Vcs => {
                if modifiers.shift && matches!(code, KeyCode::Char('s' | 'S')) {
                    let _ = self.toggle_top_vcs_stage();
                    return true;
                }
                if !modifiers.shift && code == KeyCode::Enter {
                    let msg = if self.vcs_commit_draft.trim().is_empty() {
                        "wip: workstation snapshot".to_owned()
                    } else {
                        self.vcs_commit_draft.clone()
                    };
                    let _ = self.queue_vcs_commit(&msg);
                    return true;
                }
                false
            }
            SpaceKind::CommandCentre if !modifiers.shift => self.handle_command_centre_ctrl(code),
            _ => false,
        }
    }

    fn handle_command_centre_ctrl(&mut self, code: KeyCode) -> bool {
        match code {
            KeyCode::Char('n' | 'N') => {
                let idx = self
                    .command_controller
                    .workspace()
                    .ideas
                    .ideas()
                    .len()
                    .saturating_add(1);
                let ts = current_timestamp_ms();
                let title = format!("Idea #{idx} ({})", self.repo_title);
                let summary = format!("Captured at {ts}ms");
                match self.capture_command_idea(
                    &title,
                    &summary,
                    vec!["command-centre".to_owned()],
                    ts,
                ) {
                    Ok(id) => {
                        self.status_banner = format!("Captured {} ({title})", id.redact_for_log());
                    }
                    Err(err) => {
                        self.status_banner = format!("Capture idea failed: {err}");
                        self.overlay_dirty = true;
                    }
                }
                true
            }
            KeyCode::Char('p' | 'P') => {
                if let Err(err) = self.promote_latest_command_idea() {
                    self.status_banner = format!("Promote idea skipped: {err}");
                    self.overlay_dirty = true;
                }
                true
            }
            KeyCode::Char('f' | 'F') => {
                if let Err(err) = self.toggle_latest_command_focus() {
                    self.status_banner = format!("Focus toggle blocked: {err}");
                    self.shell.emit_notifier(Notifier {
                        mask: NotifierMask::ND_COMMAND_CENTRE,
                        action: NotifierAction::PropertyMutated,
                        target: None,
                    });
                    self.overlay_dirty = true;
                }
                true
            }
            _ => false,
        }
    }

    pub(super) fn try_begin_creative_drag(&mut self, area_id: AreaId, x: f32, y: f32) {
        let Some(area) = self.shell.mesh.area(area_id) else {
            self.creative_drag_anchor = None;
            return;
        };
        if area.active_space() != SpaceKind::Creative {
            self.creative_drag_anchor = None;
            return;
        }
        let ix = x.round() as i32;
        let iy = y.round() as i32;
        let [mx, my, mw, mh] = area.region(RegionSlot::Main).rect_px;
        let in_main = ix >= mx && ix < mx + mw && iy >= my && iy < my + mh;
        self.creative_drag_anchor = in_main.then_some([x, y]);
    }

    pub(super) fn try_update_creative_drag(&mut self, x: f32, y: f32) -> bool {
        let Some(anchor) = self.creative_drag_anchor else {
            return false;
        };
        if !self.pointer_down || self.focused_space() != SpaceKind::Creative {
            self.creative_drag_anchor = None;
            return false;
        }
        let dx = x - anchor[0];
        let dy = y - anchor[1];
        self.creative_drag_anchor = Some([x, y]);
        if dx.abs() <= f32::EPSILON && dy.abs() <= f32::EPSILON {
            return true;
        }
        self.shell
            .creative
            .apply_nudge(f64::from(dx), f64::from(dy));
        let (ox, oy) = self.shell.creative.canvas_offset();
        self.shell.emit_notifier(Notifier {
            mask: NotifierMask::ND_CREATIVE,
            action: NotifierAction::Edited,
            target: None,
        });
        self.status_banner = format!("Studio drag -> ({ox:.1}, {oy:.1})");
        self.overlay_dirty = true;
        true
    }
}

pub(super) fn current_timestamp_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1_000, |dur| {
            u64::try_from(dur.as_millis())
                .unwrap_or(MAX_TIMESTAMP_MS)
                .min(MAX_TIMESTAMP_MS)
        })
}

#[cfg(test)]
mod tests {
    use interlinked_crypto::blake3_hash;
    use mia_gpu::{
        KeyCode, ModifiersState, MouseButton, WindowConfig, WindowEvent, run_headless_window,
    };

    use super::*;

    fn run_step(app: &mut WorkstationApp, title: &str, batches: &[Vec<WindowEvent>]) {
        let [width, height] = app.viewport_px;
        let _ = run_headless_window(
            WindowConfig {
                title: title.to_owned(),
                width,
                height,
                max_frames: None,
            },
            batches,
            |events, presenter, _| app.handle_window_step(events, presenter),
        );
    }

    #[test]
    fn command_centre_ctrl_n_p_f_workflow_mutates_controller_and_updates_overlay() {
        let ctrl = ModifiersState {
            ctrl: true,
            ..ModifiersState::default()
        };
        let mut app = WorkstationApp::new_tabbed([1024, 600]);
        app.switch_tab(SpaceKind::CommandCentre);
        run_step(&mut app, "cc-init", &[vec![WindowEvent::RedrawRequested]]);
        let hash_initial = blake3_hash(app.framebuffer_rgba8());

        // 1. Ctrl+N captures a new idea and updates rendered overlay.
        run_step(
            &mut app,
            "cc-ctrl-n",
            &[vec![WindowEvent::Key {
                code: KeyCode::Char('n'),
                pressed: true,
                modifiers: ctrl,
            }]],
        );
        assert_eq!(app.command_controller.workspace().ideas.ideas().len(), 1);
        assert_eq!(app.command_controller.workspace().items.len(), 0);
        let hash_after_n = blake3_hash(app.framebuffer_rgba8());
        assert_ne!(hash_after_n, hash_initial);

        // 2. Ctrl+P promotes the newest unpromoted idea into a WorkItem.
        run_step(
            &mut app,
            "cc-ctrl-p",
            &[vec![WindowEvent::Key {
                code: KeyCode::Char('p'),
                pressed: true,
                modifiers: ctrl,
            }]],
        );
        assert_eq!(app.command_controller.workspace().items.len(), 1);
        assert_eq!(app.command_controller.workspace().focus.len(), 0);
        let hash_after_p = blake3_hash(app.framebuffer_rgba8());
        assert_ne!(hash_after_p, hash_after_n);

        // 3. Ctrl+F toggles focus on the latest work item (0 -> 1 -> 0).
        run_step(
            &mut app,
            "cc-ctrl-f-on",
            &[vec![WindowEvent::Key {
                code: KeyCode::Char('f'),
                pressed: true,
                modifiers: ctrl,
            }]],
        );
        assert_eq!(app.command_controller.workspace().focus.len(), 1);
        let hash_after_f = blake3_hash(app.framebuffer_rgba8());
        assert_ne!(hash_after_f, hash_after_p);

        run_step(
            &mut app,
            "cc-ctrl-f-off",
            &[vec![WindowEvent::Key {
                code: KeyCode::Char('f'),
                pressed: true,
                modifiers: ctrl,
            }]],
        );
        assert_eq!(app.command_controller.workspace().focus.len(), 0);

        // 4. Verify MAX_FOCUS_WIP = 3 is honored via Ctrl+N -> Ctrl+P -> Ctrl+F loop.
        for _ in 0..MAX_FOCUS_WIP {
            run_step(
                &mut app,
                "cc-fill-wip",
                &[vec![
                    WindowEvent::Key {
                        code: KeyCode::Char('n'),
                        pressed: true,
                        modifiers: ctrl,
                    },
                    WindowEvent::Key {
                        code: KeyCode::Char('p'),
                        pressed: true,
                        modifiers: ctrl,
                    },
                    WindowEvent::Key {
                        code: KeyCode::Char('f'),
                        pressed: true,
                        modifiers: ctrl,
                    },
                ]],
            );
        }
        assert_eq!(
            app.command_controller.workspace().focus.len(),
            MAX_FOCUS_WIP
        );

        // Adding a 4th work item and pressing Ctrl+F is blocked by MAX_FOCUS_WIP = 3.
        run_step(
            &mut app,
            "cc-wip-blocked",
            &[vec![
                WindowEvent::Key {
                    code: KeyCode::Char('n'),
                    pressed: true,
                    modifiers: ctrl,
                },
                WindowEvent::Key {
                    code: KeyCode::Char('p'),
                    pressed: true,
                    modifiers: ctrl,
                },
                WindowEvent::Key {
                    code: KeyCode::Char('f'),
                    pressed: true,
                    modifiers: ctrl,
                },
            ]],
        );
        assert_eq!(
            app.command_controller.workspace().focus.len(),
            MAX_FOCUS_WIP
        );
        assert!(app.status_banner.contains("blocked"));
    }

    #[test]
    fn vcs_ctrl_shift_s_toggles_staging_between_unstaged_and_staged() {
        let ctrl_shift = ModifiersState {
            ctrl: true,
            shift: true,
            ..ModifiersState::default()
        };
        let mut app = WorkstationApp::new_tabbed([1024, 600]);
        app.switch_tab(SpaceKind::Vcs);
        app.set_vcs_chrome(
            "main",
            vec!["main".to_owned()],
            vec!["origin/main".to_owned()],
            vec!["src/alpha.rs".to_owned(), "src/beta.rs".to_owned()],
            Vec::new(),
        );
        run_step(&mut app, "vcs-init", &[vec![WindowEvent::RedrawRequested]]);
        let hash_initial = blake3_hash(app.framebuffer_rgba8());

        // First Ctrl+Shift+S stages src/alpha.rs.
        run_step(
            &mut app,
            "vcs-stage-1",
            &[vec![WindowEvent::Key {
                code: KeyCode::Char('S'),
                pressed: true,
                modifiers: ctrl_shift,
            }]],
        );
        assert_eq!(app.vcs_unstaged, vec!["src/beta.rs"]);
        assert_eq!(app.vcs_staged, vec!["src/alpha.rs"]);
        assert_ne!(blake3_hash(app.framebuffer_rgba8()), hash_initial);

        // Second Ctrl+Shift+S stages src/beta.rs.
        run_step(
            &mut app,
            "vcs-stage-2",
            &[vec![WindowEvent::Key {
                code: KeyCode::Char('S'),
                pressed: true,
                modifiers: ctrl_shift,
            }]],
        );
        assert!(app.vcs_unstaged.is_empty());
        assert_eq!(app.vcs_staged, vec!["src/alpha.rs", "src/beta.rs"]);

        // Third Ctrl+Shift+S (with vcs_unstaged empty) unstages src/alpha.rs.
        run_step(
            &mut app,
            "vcs-unstage-1",
            &[vec![WindowEvent::Key {
                code: KeyCode::Char('S'),
                pressed: true,
                modifiers: ctrl_shift,
            }]],
        );
        assert_eq!(app.vcs_unstaged, vec!["src/alpha.rs"]);
        assert_eq!(app.vcs_staged, vec!["src/beta.rs"]);

        // Direct helper check returns exact (path, staged) tuple and queues PendingVcsAction.
        assert_eq!(
            app.take_pending_vcs_action(),
            Some(PendingVcsAction::UnstagePath("src/alpha.rs".to_owned()))
        );
        assert_eq!(app.take_pending_vcs_action(), None);
        assert_eq!(
            app.toggle_top_vcs_stage(),
            Some(("src/alpha.rs".to_owned(), true))
        );
        assert_eq!(
            app.take_pending_vcs_action(),
            Some(PendingVcsAction::StagePath("src/alpha.rs".to_owned()))
        );
    }

    #[test]
    fn vcs_ctrl_enter_queues_commit_staged_with_draft_or_default_message() {
        let ctrl = ModifiersState {
            ctrl: true,
            ..ModifiersState::default()
        };
        let mut app = WorkstationApp::new_tabbed([1024, 600]);
        app.switch_tab(SpaceKind::Vcs);
        app.set_vcs_chrome(
            "main",
            vec!["main".to_owned()],
            vec!["origin/main".to_owned()],
            vec!["src/alpha.rs".to_owned()],
            Vec::new(),
        );

        // No staged files -> Ctrl+Enter must NOT queue a commit.
        run_step(
            &mut app,
            "vcs-commit-empty-staged",
            &[vec![WindowEvent::Key {
                code: KeyCode::Enter,
                pressed: true,
                modifiers: ctrl,
            }]],
        );
        assert_eq!(app.take_pending_vcs_action(), None);
        assert!(!app.queue_vcs_commit("feat: ignored without staged files"));

        // Stage top file -> verify StagePath queued, then Ctrl+Enter with empty draft uses default.
        assert_eq!(
            app.toggle_top_vcs_stage(),
            Some(("src/alpha.rs".to_owned(), true))
        );
        assert_eq!(
            app.take_pending_vcs_action(),
            Some(PendingVcsAction::StagePath("src/alpha.rs".to_owned()))
        );
        run_step(
            &mut app,
            "vcs-commit-default",
            &[vec![WindowEvent::Key {
                code: KeyCode::Enter,
                pressed: true,
                modifiers: ctrl,
            }]],
        );
        assert_eq!(
            app.take_pending_vcs_action(),
            Some(PendingVcsAction::CommitStaged {
                message: "wip: workstation snapshot".to_owned(),
            })
        );

        // Non-empty vcs_commit_draft is used on Ctrl+Enter.
        app.vcs_commit_draft = "  feat(vcs): queue staged commit  ".to_owned();
        run_step(
            &mut app,
            "vcs-commit-draft",
            &[vec![WindowEvent::Key {
                code: KeyCode::Enter,
                pressed: true,
                modifiers: ctrl,
            }]],
        );
        assert_eq!(
            app.take_pending_vcs_action(),
            Some(PendingVcsAction::CommitStaged {
                message: "feat(vcs): queue staged commit".to_owned(),
            })
        );
        assert!(!app.queue_vcs_commit("   "));
        assert_eq!(app.take_pending_vcs_action(), None);
    }

    #[test]
    fn creative_pointer_drag_coalesces_strokes_and_ctrl_z_undoes_to_origin() {
        let ctrl = ModifiersState {
            ctrl: true,
            ..ModifiersState::default()
        };
        let mut app = WorkstationApp::new_tabbed([1280, 720]);
        app.switch_tab(SpaceKind::Creative);
        run_step(
            &mut app,
            "creative-init",
            &[vec![WindowEvent::RedrawRequested]],
        );

        let main_rect = app
            .shell
            .mesh
            .area(app.focused_area)
            .map_or([300, 100, 600, 400], |a| a.region(RegionSlot::Main).rect_px);
        let start_x = (main_rect[0] + main_rect[2] / 2) as f32;
        let start_y = (main_rect[1] + main_rect[3] / 2) as f32;

        // Press inside Main region, drag twice, release, then move again (must be ignored).
        run_step(
            &mut app,
            "creative-drag",
            &[vec![
                WindowEvent::PointerButton {
                    button: MouseButton::Left,
                    pressed: true,
                    x: start_x,
                    y: start_y,
                },
                WindowEvent::PointerMoved {
                    x: start_x + 12.5,
                    y: start_y + 5.0,
                },
                WindowEvent::PointerMoved {
                    x: start_x + 20.0,
                    y: start_y + 15.0,
                },
                WindowEvent::PointerButton {
                    button: MouseButton::Left,
                    pressed: false,
                    x: start_x + 20.0,
                    y: start_y + 15.0,
                },
                WindowEvent::PointerMoved {
                    x: start_x + 90.0,
                    y: start_y + 90.0,
                },
            ]],
        );

        assert_eq!(app.shell.creative.canvas_offset(), (20.0, 15.0));
        assert_eq!(app.shell.creative.history().len(), 1);
        assert!(app.creative_drag_anchor.is_none());
        assert!(!app.shell.creative.is_clean());

        // Ctrl+Z undoes the entire coalesced drag stroke back to origin (0.0, 0.0).
        run_step(
            &mut app,
            "creative-undo",
            &[vec![WindowEvent::Key {
                code: KeyCode::Char('z'),
                pressed: true,
                modifiers: ctrl,
            }]],
        );
        assert_eq!(app.shell.creative.canvas_offset(), (0.0, 0.0));
        assert!(app.shell.creative.is_clean());
    }

    #[test]
    fn vcs_diff_hunk_cycling_draft_editing_and_share_kill_precedence() {
        use super::super::VcsDiffHunkPreview;

        let none = ModifiersState::default();
        let mut app = WorkstationApp::new_tabbed([1280, 720]);
        app.switch_tab(SpaceKind::Vcs);
        app.set_vcs_chrome(
            "main",
            vec!["main".to_owned()],
            vec!["origin/main".to_owned()],
            Vec::new(),
            vec!["src/lib.rs".to_owned()],
        );
        app.set_vcs_diff_hunks(vec![
            VcsDiffHunkPreview {
                file_path: "src/alpha.rs".to_owned(),
                old_start: 1,
                new_start: 1,
                added: 2,
                removed: 1,
                preview_lines: vec![
                    "@@ -1,3 +1,4 @@".to_owned(),
                    " fn demo() {".to_owned(),
                    "-    let a = 1;".to_owned(),
                    "+    let a = 2;".to_owned(),
                ],
            },
            VcsDiffHunkPreview {
                file_path: "src/beta.rs".to_owned(),
                old_start: 10,
                new_start: 12,
                added: 1,
                removed: 0,
                preview_lines: vec!["+pub fn extra() {}".to_owned()],
            },
        ]);
        run_step(
            &mut app,
            "vcs-diff-init",
            &[vec![WindowEvent::RedrawRequested]],
        );
        let hash_hunk_0 = blake3_hash(app.framebuffer_rgba8());
        assert_eq!(app.vcs_diff_panel.selected_index, 0);

        // 'n' / Down cycles forward, 'p' / Up cycles back.
        for (code, expected) in [
            (KeyCode::Char('n'), 1),
            (KeyCode::Char('p'), 0),
            (KeyCode::Down, 1),
            (KeyCode::Up, 0),
        ] {
            run_step(
                &mut app,
                "vcs-hunk-cycle",
                &[vec![WindowEvent::Key {
                    code,
                    pressed: true,
                    modifiers: none,
                }]],
            );
            assert_eq!(app.vcs_diff_panel.selected_index, expected);
        }
        run_step(
            &mut app,
            "vcs-hunk-1",
            &[vec![WindowEvent::Key {
                code: KeyCode::Char('n'),
                pressed: true,
                modifiers: none,
            }]],
        );
        let hash_hunk_1 = blake3_hash(app.framebuffer_rgba8());
        assert_ne!(hash_hunk_1, hash_hunk_0);

        // Press 'c' to focus draft editor, type, backspace, verify framebuffer changes.
        run_step(
            &mut app,
            "vcs-draft-focus",
            &[vec![
                WindowEvent::Key {
                    code: KeyCode::Char('c'),
                    pressed: true,
                    modifiers: none,
                },
                WindowEvent::TextInput("feat(vcs): live draft!".to_owned()),
                WindowEvent::Key {
                    code: KeyCode::Backspace,
                    pressed: true,
                    modifiers: none,
                },
            ]],
        );
        assert!(app.vcs_commit_draft_focused);
        assert_eq!(app.vcs_commit_draft, "feat(vcs): live draft");
        let hash_draft_focused = blake3_hash(app.framebuffer_rgba8());
        assert_ne!(hash_draft_focused, hash_hunk_1);

        // Hardware Esc kill-switch takes precedence over unfocusing commit draft when share is active.
        assert!(app.toggle_live_share());
        run_step(
            &mut app,
            "vcs-esc-kill-share",
            &[vec![WindowEvent::Key {
                code: KeyCode::Escape,
                pressed: true,
                modifiers: none,
            }]],
        );
        assert!(!app.share_active);
        assert!(app.share_kill_switch_revoked);
        assert!(app.vcs_commit_draft_focused);

        // Second Esc (with share inactive) unfocuses commit draft.
        run_step(
            &mut app,
            "vcs-esc-unfocus",
            &[vec![WindowEvent::Key {
                code: KeyCode::Escape,
                pressed: true,
                modifiers: none,
            }]],
        );
        assert!(!app.vcs_commit_draft_focused);

        // Re-focus draft, append suffix, and Enter commits + clears draft and focus.
        run_step(
            &mut app,
            "vcs-draft-submit",
            &[vec![
                WindowEvent::Key {
                    code: KeyCode::Char('c'),
                    pressed: true,
                    modifiers: none,
                },
                WindowEvent::TextInput(" ok".to_owned()),
                WindowEvent::Key {
                    code: KeyCode::Enter,
                    pressed: true,
                    modifiers: none,
                },
            ]],
        );
        assert!(!app.vcs_commit_draft_focused);
        assert!(app.vcs_commit_draft.is_empty());
        assert_eq!(
            app.take_pending_vcs_action(),
            Some(PendingVcsAction::CommitStaged {
                message: "feat(vcs): live draft ok".to_owned(),
            })
        );
    }

    #[test]
    fn creative_p_v_d_keys_export_and_update_framebuffer() {
        let none = ModifiersState::default();
        let mut app = WorkstationApp::new_tabbed([1280, 720]);
        app.switch_tab(SpaceKind::Creative);
        run_step(&mut app, "cr-init", &[vec![WindowEvent::RedrawRequested]]);
        let hash_initial = blake3_hash(app.framebuffer_rgba8());

        for (code, expected_kind) in [
            (KeyCode::Char('p'), CreativeExportKind::Png),
            (KeyCode::Char('v'), CreativeExportKind::Svg),
            (KeyCode::Char('d'), CreativeExportKind::Dxf),
        ] {
            run_step(
                &mut app,
                "cr-export-key",
                &[vec![WindowEvent::Key {
                    code,
                    pressed: true,
                    modifiers: none,
                }]],
            );
            let art = app.take_last_creative_export();
            assert_eq!(art.as_ref().map(|a| a.kind), Some(expected_kind));
            assert!(
                app.shell
                    .creative
                    .last_export_summary()
                    .is_some_and(|s| !s.is_empty())
            );
        }
        assert_ne!(blake3_hash(app.framebuffer_rgba8()), hash_initial);
    }

    #[test]
    fn creative_w_key_exports_wav_and_updates_banner_framebuffer_and_view_node() {
        let none = ModifiersState::default();
        let mut app = WorkstationApp::new_tabbed([1280, 720]);
        app.switch_tab(SpaceKind::Creative);
        run_step(
            &mut app,
            "cr-wav-init",
            &[vec![WindowEvent::RedrawRequested]],
        );
        let hash_initial = blake3_hash(app.framebuffer_rgba8());

        run_step(
            &mut app,
            "cr-wav-key",
            &[vec![WindowEvent::Key {
                code: KeyCode::Char('w'),
                pressed: true,
                modifiers: none,
            }]],
        );

        let art = app.take_last_creative_export();
        assert_eq!(art.as_ref().map(|a| a.kind), Some(CreativeExportKind::Wav));
        assert!(app.status_banner.contains("wav 44100Hz 100ms 17684B"));
        assert!(
            app.shell
                .creative
                .last_export_summary()
                .is_some_and(|s| s == "wav 44100Hz 100ms 17684B")
        );
        assert_ne!(blake3_hash(app.framebuffer_rgba8()), hash_initial);

        let html = app.render_html_snapshot();
        assert!(html.contains("export=wav 44100Hz 100ms 17684B"));
    }
}
