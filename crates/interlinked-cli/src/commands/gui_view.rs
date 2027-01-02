#![forbid(unsafe_code)]
//! Helper module for `interlinked gui`: `--off-root` PM workspace store resolution and
//! atomic auto-persistence, plus read-only universal TUI (`--view-tui`) and semantic HTML
//! (`--view-html`) snapshot rendering.

#[cfg(feature = "mia-gui")]
use std::fs;
#[cfg(feature = "mia-gui")]
use std::path::{Path, PathBuf};

#[cfg(feature = "mia-gui")]
use interlinked_core::json::{JsonValue, parse_json};
#[cfg(feature = "mia-gui")]
use interlinked_core::off_root::resolve_agent_data_dir;
#[cfg(feature = "mia-gui")]
use interlinked_core::util::atomic_write_lf;

#[cfg(feature = "mia-gui")]
use super::gui_cmd::GuiTabChoice;
#[cfg(feature = "mia-gui")]
use super::protocol_spine::j_obj;

#[cfg(feature = "mia-gui")]
const PM_STORE_FILE: &str = "pm.json";
#[cfg(feature = "mia-gui")]
pub(super) const DEFAULT_TUI_VIEW_COLS: usize = 96;

#[cfg(feature = "mia-gui")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum GuiViewFormat {
    Tui,
    Html,
}

#[cfg(feature = "mia-gui")]
impl GuiViewFormat {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Tui => "tui",
            Self::Html => "html",
        }
    }
}

#[cfg(feature = "mia-gui")]
pub(super) fn resolve_gui_pm_store_path(
    root: &Path,
    off_root: bool,
    home_override: Option<&Path>,
) -> PathBuf {
    let (_, data_dir) = resolve_agent_data_dir(root, off_root, home_override);
    data_dir.join(PM_STORE_FILE)
}

#[cfg(feature = "mia-gui")]
pub(super) fn try_load_persisted_pm_at(pm_path: &Path) -> Option<interlinked_pm::ProjectWorkspace> {
    if !pm_path.is_file() {
        return None;
    }
    let raw = fs::read_to_string(pm_path).ok()?;
    let val = parse_json(&raw).ok()?;
    interlinked_pm::ProjectWorkspace::from_json(&val).ok()
}

#[cfg(feature = "mia-gui")]
pub(super) fn persist_pm_if_dirty(
    app: &mut mia_gui::WorkstationApp,
    pm_path: &Path,
) -> Result<bool, String> {
    if !app.take_pm_dirty() {
        return Ok(false);
    }
    let serialized = app
        .command_controller
        .workspace()
        .to_json()
        .to_pretty_string();
    atomic_write_lf(pm_path, &serialized).map_err(|e| {
        format!(
            "failed persisting PM workspace '{}': {e}",
            pm_path.display()
        )
    })?;
    Ok(true)
}

#[cfg(feature = "mia-gui")]
pub(super) fn hydrate_vcs_diff_hunks(app: &mut mia_gui::WorkstationApp, target_dir: &Path) {
    let Ok(raw_hunks) = drongo_git::GitWorktreeOps::read_worktree_diff_hunks(
        target_dir,
        mia_gui::MAX_VCS_DIFF_HUNKS,
    ) else {
        return;
    };
    let previews = raw_hunks
        .into_iter()
        .map(|hunk| mia_gui::VcsDiffHunkPreview {
            file_path: hunk.file_path,
            old_start: hunk.old_start,
            new_start: hunk.new_start,
            added: u32::try_from(hunk.added).unwrap_or(u32::MAX),
            removed: u32::try_from(hunk.removed).unwrap_or(u32::MAX),
            preview_lines: hunk.preview_lines,
        })
        .collect();
    app.set_vcs_diff_hunks(previews);
}

#[cfg(feature = "mia-gui")]
pub(super) fn render_view_export(
    app: &mia_gui::WorkstationApp,
    format: GuiViewFormat,
    tab: GuiTabChoice,
    off_root: bool,
    pm_hydrated: bool,
) -> (String, JsonValue) {
    let view = match format {
        GuiViewFormat::Tui => app.render_tui_snapshot(DEFAULT_TUI_VIEW_COLS),
        GuiViewFormat::Html => app.render_html_snapshot(),
    };
    let json = j_obj([
        ("ok", JsonValue::Bool(true)),
        ("featureEnabled", JsonValue::Bool(true)),
        ("activeTab", JsonValue::Str(tab.label().to_string())),
        ("spaceCount", JsonValue::Int(6)),
        ("offRoot", JsonValue::Bool(off_root)),
        ("pmHydrated", JsonValue::Bool(pm_hydrated)),
        ("viewFormat", JsonValue::Str(format.as_str().to_string())),
        ("view", JsonValue::Str(view.clone())),
    ]);
    (view, json)
}

#[cfg(all(test, feature = "mia-gui"))]
mod tests {
    use std::env;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;
    use crate::commands::gui_cmd::{
        GuiTabChoice, hydrate_tabbed_workstation_app_with_options, run_gui_with_home,
    };

    static GUI_VIEW_SEQ: AtomicU64 = AtomicU64::new(0);

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|x| (*x).to_string()).collect()
    }

    fn temp_pair(tag: &str) -> Result<(PathBuf, PathBuf), String> {
        let seq = GUI_VIEW_SEQ.fetch_add(1, Ordering::Relaxed);
        let base = env::temp_dir().join(format!(
            "interlinked-cli-gui-view-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let repo = base.join("repo");
        let home = base.join("home");
        fs::create_dir_all(repo.join("src")).map_err(|e| e.to_string())?;
        fs::create_dir_all(&home).map_err(|e| e.to_string())?;
        fs::write(repo.join("src/main.rs"), "fn main() {}\n").map_err(|e| e.to_string())?;
        Ok((repo, home))
    }

    #[test]
    fn gui_view_tui_and_html_render_readonly_snapshots_with_json_envelope() -> Result<(), String> {
        let (repo, home) = temp_pair("views")?;
        let target = repo.to_string_lossy().to_string();

        let hydrated = hydrate_tabbed_workstation_app_with_options(
            &repo,
            960,
            540,
            GuiTabChoice::Studio,
            true,
            Some(&home),
        );
        assert!(!hydrated.pm_hydrated);

        let (tui, tui_json) = render_view_export(
            &hydrated.app,
            GuiViewFormat::Tui,
            GuiTabChoice::Studio,
            true,
            hydrated.pm_hydrated,
        );
        assert!(tui.contains("6: Studio"));
        assert!(
            tui.lines()
                .all(|line| line.chars().count() <= DEFAULT_TUI_VIEW_COLS)
        );
        assert_eq!(
            tui_json.get("activeTab").and_then(JsonValue::as_str),
            Some("6: Studio")
        );
        assert_eq!(
            tui_json.get("spaceCount").and_then(JsonValue::as_i64),
            Some(6)
        );
        assert_eq!(
            tui_json.get("viewFormat").and_then(JsonValue::as_str),
            Some("tui")
        );
        assert_eq!(
            tui_json.get("view").and_then(JsonValue::as_str),
            Some(tui.as_str())
        );

        let (html, html_json) = render_view_export(
            &hydrated.app,
            GuiViewFormat::Html,
            GuiTabChoice::Studio,
            true,
            hydrated.pm_hydrated,
        );
        assert!(html.contains("6: Studio"));
        assert!(html.contains("data-il-route=\"tab/studio\""));
        assert_eq!(
            html_json.get("viewFormat").and_then(JsonValue::as_str),
            Some("html")
        );
        assert_eq!(
            html_json.get("spaceCount").and_then(JsonValue::as_i64),
            Some(6)
        );

        // CLI execution remains strictly read-only for both raw and --json.
        assert_eq!(
            run_gui_with_home(
                &s(&[
                    "--target",
                    &target,
                    "--tab",
                    "studio",
                    "--off-root",
                    "--view-tui"
                ]),
                Some(&home),
            ),
            0
        );
        assert_eq!(
            run_gui_with_home(
                &s(&[
                    "--target",
                    &target,
                    "--tab",
                    "command",
                    "--off-root",
                    "--view-html",
                    "--json",
                ]),
                Some(&home),
            ),
            0
        );
        assert!(!repo.join(".agents").exists());
        assert!(!hydrated.pm_store_path.exists());

        if let Some(parent) = repo.parent() {
            let _ = fs::remove_dir_all(parent);
        }
        Ok(())
    }

    #[test]
    fn gui_off_root_persists_dirty_pm_workspace_and_rehydrates_cleanly() -> Result<(), String> {
        let (repo, home) = temp_pair("off-root-pm")?;

        let mut first = hydrate_tabbed_workstation_app_with_options(
            &repo,
            800,
            480,
            GuiTabChoice::Command,
            true,
            Some(&home),
        );
        assert!(!first.pm_hydrated);
        assert!(first.pm_store_path.starts_with(&home));
        assert!(!persist_pm_if_dirty(&mut first.app, &first.pm_store_path)?);
        assert!(!first.pm_store_path.exists());

        // Mutate Command Centre PM state (marks pm_dirty = true) and persist atomically.
        let _ = first
            .app
            .capture_command_idea(
                "Off-Root Auto-Persist",
                "Persisted automatically on pm_dirty",
                vec!["gui".to_string()],
                1_710_000_000_000,
            )
            .map_err(|e| e.to_string())?;
        assert!(first.app.is_pm_dirty());
        assert!(persist_pm_if_dirty(&mut first.app, &first.pm_store_path)?);
        assert!(!first.app.is_pm_dirty());
        assert!(first.pm_store_path.is_file());
        assert!(!repo.join(".agents").exists());

        // Re-hydrating with --off-root loads the persisted PM workspace into both shell & controller.
        let second = hydrate_tabbed_workstation_app_with_options(
            &repo,
            800,
            480,
            GuiTabChoice::Command,
            true,
            Some(&home),
        );
        assert!(second.pm_hydrated);
        assert_eq!(
            second
                .app
                .command_controller
                .workspace()
                .ideas
                .ideas()
                .len(),
            1
        );
        let html = second.app.render_html_snapshot();
        assert!(html.contains("ideas=1 items=0 focus=0/3 pm_dirty=false"));

        if let Some(parent) = repo.parent() {
            let _ = fs::remove_dir_all(parent);
        }
        Ok(())
    }

    struct RaiiTempGuard {
        path: PathBuf,
    }

    impl Drop for RaiiTempGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn hydrate_vcs_diff_hunks_populates_panel_and_projects_diff_line() -> Result<(), String> {
        use std::process::{Command, Stdio};

        let seq = GUI_VIEW_SEQ.fetch_add(1, Ordering::Relaxed);
        let base = env::temp_dir().join(format!(
            "interlinked-cli-gui-vcs-diff-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let repo = base.join("repo");
        let home = base.join("home");
        fs::create_dir_all(repo.join("src")).map_err(|e| e.to_string())?;
        fs::create_dir_all(&home).map_err(|e| e.to_string())?;
        let _guard = RaiiTempGuard { path: base };

        let tracked = repo.join("src/lib.rs");
        fs::write(&tracked, "pub fn answer() -> u32 {\n    41\n}\n").map_err(|e| e.to_string())?;

        let run_git = |g_args: &[&str]| -> Result<(), String> {
            let out = Command::new("git")
                .arg("-C")
                .arg(&repo)
                .args(g_args)
                .stdin(Stdio::null())
                .output()
                .map_err(|e| e.to_string())?;
            if !out.status.success() {
                return Err(format!(
                    "git {:?} failed: {}",
                    g_args,
                    String::from_utf8_lossy(&out.stderr)
                ));
            }
            Ok(())
        };

        run_git(&["init", "-q"])?;
        run_git(&["config", "user.email", "mia@interlinked.local"])?;
        run_git(&["config", "user.name", "Mia Diff"])?;
        run_git(&["add", "."])?;
        run_git(&["commit", "-q", "-m", "feat: seed diff fixture"])?;

        // Introduce an unstaged modification in the tracked file.
        fs::write(&tracked, "pub fn answer() -> u32 {\n    42\n}\n").map_err(|e| e.to_string())?;

        let mut hydrated = hydrate_tabbed_workstation_app_with_options(
            &repo,
            800,
            480,
            GuiTabChoice::Drongo,
            true,
            Some(&home),
        );
        hydrate_vcs_diff_hunks(&mut hydrated.app, &repo);

        assert!(!hydrated.app.vcs_diff_panel.hunks.is_empty());
        assert_eq!(hydrated.app.vcs_diff_panel.hunks[0].file_path, "src/lib.rs");
        assert!(hydrated.app.vcs_diff_panel.hunks[0].added >= 1);
        assert!(hydrated.app.vcs_diff_panel.hunks[0].removed >= 1);

        let view_json = interlinked_dispatch::view_node_to_json(&hydrated.app.project_view_node())
            .to_compact_string();
        assert!(
            view_json.contains("Diff:") && view_json.contains("src/lib.rs"),
            "expected projected ViewNode to include Diff: hunk summary, got: {view_json}"
        );
        Ok(())
    }

    #[test]
    fn vcs_draft_keyboard_typing_commits_staged_file_and_clears_diff_hunks() -> Result<(), String> {
        use std::process::{Command, Stdio};

        let seq = GUI_VIEW_SEQ.fetch_add(1, Ordering::Relaxed);
        let base = env::temp_dir().join(format!(
            "interlinked-cli-gui-vcs-draft-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let repo = base.join("repo");
        let home = base.join("home");
        fs::create_dir_all(repo.join("src")).map_err(|e| e.to_string())?;
        fs::create_dir_all(&home).map_err(|e| e.to_string())?;
        let _guard = RaiiTempGuard { path: base };

        let tracked = repo.join("src/lib.rs");
        fs::write(&tracked, "pub fn answer() -> u32 {\n    1\n}\n").map_err(|e| e.to_string())?;

        let run_git = |g_args: &[&str]| -> Result<String, String> {
            let out = Command::new("git")
                .arg("-C")
                .arg(&repo)
                .args(g_args)
                .stdin(Stdio::null())
                .output()
                .map_err(|e| e.to_string())?;
            if !out.status.success() {
                return Err(format!(
                    "git {:?} failed: {}",
                    g_args,
                    String::from_utf8_lossy(&out.stderr)
                ));
            }
            Ok(String::from_utf8_lossy(&out.stdout).to_string())
        };

        let _ = run_git(&["init", "-q"])?;
        let _ = run_git(&["config", "user.email", "mia@interlinked.local"])?;
        let _ = run_git(&["config", "user.name", "Mia Commit"])?;
        let _ = run_git(&["add", "."])?;
        let _ = run_git(&["commit", "-q", "-m", "feat: initial commit"])?;

        fs::write(&tracked, "pub fn answer() -> u32 {\n    42\n}\n").map_err(|e| e.to_string())?;
        let _ = run_git(&["add", "src/lib.rs"])?;

        let mut hydrated = hydrate_tabbed_workstation_app_with_options(
            &repo,
            800,
            480,
            GuiTabChoice::Drongo,
            true,
            Some(&home),
        );
        hydrate_vcs_diff_hunks(&mut hydrated.app, &repo);
        hydrated.app.set_vcs_chrome(
            "main",
            vec!["main".to_string()],
            vec![],
            vec![],
            vec!["src/lib.rs".to_string()],
        );

        let events = vec![
            mia_gpu::WindowEvent::Key {
                code: mia_gpu::KeyCode::Char('c'),
                pressed: true,
                modifiers: mia_gpu::ModifiersState::default(),
            },
            mia_gpu::WindowEvent::TextInput("feat(vcs): live draft".to_string()),
            mia_gpu::WindowEvent::Key {
                code: mia_gpu::KeyCode::Enter,
                pressed: true,
                modifiers: mia_gpu::ModifiersState::default(),
            },
        ];
        let _ = mia_gpu::run_headless_window(
            mia_gpu::WindowConfig {
                title: "vcs-draft".to_string(),
                width: 800,
                height: 480,
                max_frames: None,
            },
            &[events],
            |batch, presenter, _| hydrated.app.handle_window_step(batch, presenter),
        );

        let res = crate::commands::gui_cmd::apply_pending_vcs_action(&mut hydrated.app, &repo)
            .ok_or_else(|| "expected PendingVcsAction::CommitStaged".to_string())??;
        assert!(res.contains("Git committed"));
        let log_out = run_git(&["log", "-1", "--pretty=%s"])?;
        assert_eq!(log_out.trim(), "feat(vcs): live draft");
        assert!(hydrated.app.vcs_commit_draft.is_empty());
        assert!(!hydrated.app.vcs_commit_draft_focused);
        Ok(())
    }

    #[test]
    fn creative_export_router_actions_update_projected_view_node() -> Result<(), String> {
        let mut app = mia_gui::WorkstationApp::new_tabbed([800, 480]);
        let mut router = mia_gui::WorkstationApp::build_live_dispatch_router();
        let epoch = router.current_focus_epoch();
        let principal = interlinked_dispatch::Principal::local_hardware(
            [0x11; 32],
            2,
            interlinked_dispatch::AgentGrantFlags::WRITE_FS,
        );

        for (route, needle) in [
            (mia_gui::ROUTE_CREATIVE_EXPORT_PNG, "png"),
            (mia_gui::ROUTE_CREATIVE_EXPORT_SVG, "svg"),
            (mia_gui::ROUTE_CREATIVE_EXPORT_DXF, "dxf"),
            (mia_gui::ROUTE_CREATIVE_EXPORT_WAV, "wav"),
        ] {
            let out = router.dispatch(
                &mut app,
                interlinked_dispatch::RouteRequest {
                    path: route.to_string(),
                    principal,
                    focus_epoch: epoch,
                    payload: JsonValue::Null,
                },
            );
            assert_eq!(out.status, interlinked_dispatch::RouteStatus::Ok);
            let json = interlinked_dispatch::view_node_to_json(&out.view).to_compact_string();
            assert!(
                json.contains("export=") && json.contains(needle),
                "expected projected view to mention export={needle}, got: {json}"
            );
        }

        let digest_out = router.dispatch(
            &mut app,
            interlinked_dispatch::RouteRequest {
                path: mia_gui::ROUTE_COMMAND_SPRINT_DIGEST.to_string(),
                principal,
                focus_epoch: epoch,
                payload: JsonValue::Null,
            },
        );
        assert_eq!(digest_out.status, interlinked_dispatch::RouteStatus::Ok);
        assert!(app.status_banner.starts_with("Sprint:"));
        Ok(())
    }
}
