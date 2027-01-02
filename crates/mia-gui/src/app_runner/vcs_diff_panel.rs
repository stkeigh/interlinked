//! Pure Sans-I/O working-tree diff hunk preview state for `SpaceVcs` (`2: Drongo`).

/// Maximum number of diff hunks retained in [`VcsDiffPanelState`].
pub const MAX_VCS_DIFF_HUNKS: usize = 64;

/// Maximum number of preview lines retained per [`VcsDiffHunkPreview`].
pub const MAX_VCS_DIFF_PREVIEW_LINES: usize = 16;

/// Pure data representation of a single unified diff hunk preview.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VcsDiffHunkPreview {
    pub file_path: String,
    pub old_start: u32,
    pub new_start: u32,
    pub added: u32,
    pub removed: u32,
    pub preview_lines: Vec<String>,
}

/// Bounded working-tree diff hunk list and active selection cursor.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VcsDiffPanelState {
    pub hunks: Vec<VcsDiffHunkPreview>,
    pub selected_index: usize,
}

impl VcsDiffPanelState {
    /// Replaces the tracked hunks, enforcing [`MAX_VCS_DIFF_HUNKS`] and
    /// [`MAX_VCS_DIFF_PREVIEW_LINES`], stripping control characters from paths and
    /// preview lines, and clamping [`Self::selected_index`].
    pub fn set_hunks(&mut self, hunks: Vec<VcsDiffHunkPreview>) {
        self.hunks = hunks
            .into_iter()
            .take(MAX_VCS_DIFF_HUNKS)
            .map(sanitize_hunk)
            .collect();
        if self.hunks.is_empty() {
            self.selected_index = 0;
        } else {
            self.selected_index = self.selected_index.min(self.hunks.len() - 1);
        }
    }

    /// Advances the active selection to the next hunk with wrap-around, or returns `None`
    /// when no hunks are loaded.
    pub fn select_next(&mut self) -> Option<usize> {
        let len = self.hunks.len();
        if len == 0 {
            self.selected_index = 0;
            return None;
        }
        let cur = self.selected_index.min(len - 1);
        self.selected_index = (cur + 1) % len;
        Some(self.selected_index)
    }

    /// Moves the active selection to the previous hunk with wrap-around, or returns `None`
    /// when no hunks are loaded.
    pub fn select_prev(&mut self) -> Option<usize> {
        let len = self.hunks.len();
        if len == 0 {
            self.selected_index = 0;
            return None;
        }
        let cur = self.selected_index.min(len - 1);
        self.selected_index = if cur == 0 { len - 1 } else { cur - 1 };
        Some(self.selected_index)
    }

    /// Returns the currently selected hunk, if any hunks are present.
    #[must_use]
    pub fn selected(&self) -> Option<&VcsDiffHunkPreview> {
        if self.hunks.is_empty() {
            return None;
        }
        let idx = self.selected_index.min(self.hunks.len() - 1);
        self.hunks.get(idx)
    }

    /// Computes the saturating `(added, removed)` line totals across all retained hunks.
    #[must_use]
    pub fn total_added_removed(&self) -> (u32, u32) {
        let mut added = 0u32;
        let mut removed = 0u32;
        for hunk in &self.hunks {
            added = added.saturating_add(hunk.added);
            removed = removed.saturating_add(hunk.removed);
        }
        (added, removed)
    }

    /// Renders a single-line deterministic summary of the current diff hunk state.
    #[must_use]
    pub fn summary_line(&self) -> String {
        if self.hunks.is_empty() {
            return "Diff: 0 hunks (+0/-0)".to_owned();
        }
        let (added, removed) = self.total_added_removed();
        let idx = self.selected_index.min(self.hunks.len() - 1);
        if let Some(sel) = self.hunks.get(idx) {
            format!(
                "Diff: {} hunks (+{added}/-{removed}) [sel {}/{}: {} @@ -{} +{}]",
                self.hunks.len(),
                idx + 1,
                self.hunks.len(),
                sel.file_path,
                sel.old_start,
                sel.new_start
            )
        } else {
            "Diff: 0 hunks (+0/-0)".to_owned()
        }
    }
}

fn sanitize_hunk(hunk: VcsDiffHunkPreview) -> VcsDiffHunkPreview {
    let file_path = strip_control_chars(&hunk.file_path);
    let preview_lines = hunk
        .preview_lines
        .into_iter()
        .take(MAX_VCS_DIFF_PREVIEW_LINES)
        .map(|line| strip_control_chars(&line))
        .collect();
    VcsDiffHunkPreview {
        file_path,
        old_start: hunk.old_start,
        new_start: hunk.new_start,
        added: hunk.added,
        removed: hunk.removed,
        preview_lines,
    }
}

fn strip_control_chars(input: &str) -> String {
    input.chars().filter(|c| !c.is_control()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_hunk(
        path: &str,
        old_start: u32,
        new_start: u32,
        added: u32,
        removed: u32,
    ) -> VcsDiffHunkPreview {
        VcsDiffHunkPreview {
            file_path: path.to_owned(),
            old_start,
            new_start,
            added,
            removed,
            preview_lines: vec![format!("+{path}:{new_start}")],
        }
    }

    #[test]
    fn set_hunks_enforces_hunk_and_preview_line_caps_and_strips_control_chars() {
        let mut state = VcsDiffPanelState::default();
        let many_lines: Vec<String> = (0..(MAX_VCS_DIFF_PREVIEW_LINES + 10))
            .map(|i| format!("+line\x07_{i}\n"))
            .collect();
        let hunks: Vec<VcsDiffHunkPreview> = (0..(MAX_VCS_DIFF_HUNKS + 12))
            .map(|i| VcsDiffHunkPreview {
                file_path: format!("src/file_{i}\x1b[31m.rs\r\n"),
                old_start: i as u32 + 1,
                new_start: i as u32 + 2,
                added: 2,
                removed: 1,
                preview_lines: many_lines.clone(),
            })
            .collect();

        state.set_hunks(hunks);
        assert_eq!(state.hunks.len(), MAX_VCS_DIFF_HUNKS);
        for hunk in &state.hunks {
            assert_eq!(hunk.preview_lines.len(), MAX_VCS_DIFF_PREVIEW_LINES);
            assert!(!hunk.file_path.chars().any(char::is_control));
            for line in &hunk.preview_lines {
                assert!(!line.chars().any(char::is_control));
            }
        }
        assert_eq!(state.selected_index, 0);

        // Shrinking hunks clamps selected_index cleanly; clearing resets to 0.
        state.selected_index = 40;
        state.set_hunks(vec![sample_hunk("src/a.rs", 1, 1, 3, 1)]);
        assert_eq!(state.selected_index, 0);
        state.set_hunks(Vec::new());
        assert_eq!(state.selected_index, 0);
        assert_eq!(state.selected(), None);
    }

    #[test]
    fn select_next_and_prev_wrap_around_and_handle_empty_state() {
        let mut state = VcsDiffPanelState::default();
        assert_eq!(state.select_next(), None);
        assert_eq!(state.select_prev(), None);
        assert_eq!(state.selected(), None);

        state.set_hunks(vec![
            sample_hunk("src/one.rs", 10, 12, 4, 2),
            sample_hunk("src/two.rs", 20, 21, 1, 0),
            sample_hunk("src/three.rs", 30, 35, 7, 3),
        ]);
        assert_eq!(state.selected_index, 0);
        assert_eq!(state.select_next(), Some(1));
        assert_eq!(state.select_next(), Some(2));
        assert_eq!(state.select_next(), Some(0));
        assert_eq!(state.select_prev(), Some(2));
        assert_eq!(state.select_prev(), Some(1));
        assert_eq!(state.select_prev(), Some(0));
        assert_eq!(
            state.selected().map(|h| h.file_path.as_str()),
            Some("src/one.rs")
        );
    }

    #[test]
    fn total_added_removed_saturates_and_summary_line_formats_empty_and_populated() {
        let mut state = VcsDiffPanelState::default();
        assert_eq!(state.total_added_removed(), (0, 0));
        assert_eq!(state.summary_line(), "Diff: 0 hunks (+0/-0)");

        state.set_hunks(vec![
            sample_hunk("src/alpha.rs", 14, 18, 5, 2),
            sample_hunk("src/beta.rs", 40, 42, 3, 1),
        ]);
        assert_eq!(state.total_added_removed(), (8, 3));
        assert_eq!(
            state.summary_line(),
            "Diff: 2 hunks (+8/-3) [sel 1/2: src/alpha.rs @@ -14 +18]"
        );

        assert_eq!(state.select_next(), Some(1));
        assert_eq!(
            state.summary_line(),
            "Diff: 2 hunks (+8/-3) [sel 2/2: src/beta.rs @@ -40 +42]"
        );

        // Verify saturating arithmetic on overflow.
        state.set_hunks(vec![
            sample_hunk("src/max_a.rs", 1, 1, u32::MAX, u32::MAX),
            sample_hunk("src/max_b.rs", 2, 2, 10, 5),
        ]);
        assert_eq!(state.total_added_removed(), (u32::MAX, u32::MAX));
    }
}
