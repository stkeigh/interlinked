//! Live Ring-2 loopback web mirror wrapping a real 6-tab [`WorkstationApp`] behind
//! [`DualPlaceWebBridge`].
//!
//! Exposes a single shared `(WorkstationApp, DispatchRouter<WorkstationApp>)` simultaneously
//! to local `HardwareLocal` desktop dispatches and loopback `RemotePeer` HTTP/1.1 + SSE
//! clients, gated by an atomic hardware `Esc` kill-switch.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use interlinked_core::json::JsonValue;
use interlinked_dispatch::{
    AgentGrantFlags, InputOrigin, Principal, RouteOutcome, RouteStatus, SseChatMessage,
    SseCollabFileEvent, SseEventRecord, ViewNode, render_view_document_html,
};
use interlinked_platform_adapters::{
    AdapterError, DualPlaceWebBridge, PqCollabBridgeReport, WebBridgeConfig,
    run_pq_collab_loopback_into_bridge,
};
use interlinked_surface_proto::CollabEvent;
use mia_gui::WorkstationApp;
use mia_gui::app_runner::view_projection::ROUTE_SHARE_KILL_ESC;

const LOCAL_WORKSTATION_KEY_ID: [u8; 32] = [0x11; 32];
const LOCAL_AUTONOMY_LEVEL: u8 = 4;
const REMOTE_AUTONOMY_LEVEL: u8 = 2;
const DEFAULT_EVENTS_PATH: &str = "/events";

/// Live Ring-2 loopback web mirror backing a real 6-tab [`WorkstationApp`] through
/// [`DualPlaceWebBridge`].
pub struct LiveWorkstationWebMirror {
    bridge: DualPlaceWebBridge<WorkstationApp>,
}

impl LiveWorkstationWebMirror {
    /// Boots a [`WorkstationApp::new_tabbed`] instance paired with
    /// [`WorkstationApp::build_live_dispatch_router`] behind a loopback-only
    /// [`DualPlaceWebBridge`].
    pub fn start(
        width: u32,
        height: u32,
        remote_peer_key_id: [u8; 32],
    ) -> Result<Self, AdapterError> {
        let clamped_w = width.max(1);
        let clamped_h = height.max(1);
        let app = WorkstationApp::new_tabbed([clamped_w, clamped_h]);
        let mut router = WorkstationApp::build_live_dispatch_router();
        let _ = router.advance_focus_epoch();

        let shared = Arc::new(Mutex::new((app, router)));
        let remote_principal = Principal::new(
            remote_peer_key_id,
            REMOTE_AUTONOMY_LEVEL,
            InputOrigin::RemotePeer {
                peer_key_id: remote_peer_key_id,
            },
            AgentGrantFlags::WRITE_FS,
        );
        let bridge =
            DualPlaceWebBridge::start(shared, WebBridgeConfig::loopback_default(remote_principal))?;
        Ok(Self { bridge })
    }

    /// Returns the bound loopback `127.0.0.1:<port>` address of the live web bridge.
    #[must_use]
    pub fn addr(&self) -> SocketAddr {
        self.bridge.local_addr()
    }

    /// Dispatches a local `HardwareLocal` workstation action against the shared
    /// [`WorkstationApp`] and [`interlinked_dispatch::DispatchRouter`].
    pub fn apply_local_action(&self, path: &str, payload: JsonValue) -> RouteOutcome {
        let local_principal = Principal::local_hardware(
            LOCAL_WORKSTATION_KEY_ID,
            LOCAL_AUTONOMY_LEVEL,
            AgentGrantFlags::WRITE_FS | AgentGrantFlags::READ_FS,
        );
        match self
            .bridge
            .apply_local_desktop_action(path, local_principal, payload)
        {
            Ok(outcome) => outcome,
            Err(err) => RouteOutcome {
                status: RouteStatus::DeniedPolicy(err.to_string()),
                view: ViewNode::Text {
                    value: err.to_string(),
                },
                audit_note: format!("local action '{path}' failed: {err}"),
            },
        }
    }

    /// Latches the hardware `Esc` kill-switch on both the underlying [`WorkstationApp`]
    /// and [`DualPlaceWebBridge`], immediately rejecting subsequent remote web actions
    /// with `403 Forbidden` while preserving `HardwareLocal` control.
    pub fn trigger_esc_kill_switch(&self) -> u64 {
        let _ = self.apply_local_action(ROUTE_SHARE_KILL_ESC, JsonValue::Null);
        self.bridge.trigger_esc_kill_switch().unwrap_or(1)
    }

    /// Returns `true` iff the shared [`WorkstationApp`] Command Centre PM state has
    /// unpersisted mutations (`pm_dirty`).
    #[must_use]
    pub fn is_pm_dirty(&self) -> bool {
        self.bridge
            .shared_state()
            .lock()
            .map(|guard| guard.0.is_pm_dirty())
            .unwrap_or(false)
    }

    /// Projects the current canonical [`ViewNode`] from the live shared [`WorkstationApp`].
    pub fn current_view(&self) -> Result<ViewNode, AdapterError> {
        self.bridge.current_view()
    }

    /// Renders a self-contained HTML5 SSE document for the current live [`WorkstationApp`] view.
    pub fn render_document_html(&self, page_title: &str) -> Result<String, AdapterError> {
        let view = self.current_view()?;
        Ok(render_view_document_html(
            &view,
            page_title,
            DEFAULT_EVENTS_PATH,
        ))
    }

    /// Posts a local desktop chat message (`is_local = true`) into the live SSE event ring.
    pub fn post_local_chat(
        &self,
        sender: &str,
        text: &str,
    ) -> Result<SseChatMessage, AdapterError> {
        self.bridge.post_local_chat(sender, text)
    }

    /// Returns up to `limit` most recent chat messages in chronological order.
    pub fn recent_chat(&self, limit: usize) -> Result<Vec<SseChatMessage>, AdapterError> {
        self.bridge.recent_chat(limit)
    }

    /// Maps a [`CollabEvent`] into the mirror's live loopback SSE event ring.
    pub fn ingest_collab_event(
        &self,
        event: &CollabEvent,
        filename_hint: Option<&str>,
        blake3_hex: Option<&str>,
        total_chunks: u32,
    ) -> Result<Option<SseEventRecord>, AdapterError> {
        self.bridge
            .ingest_collab_event(event, filename_hint, blake3_hex, total_chunks)
    }

    /// Returns up to `limit` most recent collaborative file-transfer events in chronological order.
    pub fn recent_collab_files(
        &self,
        limit: usize,
    ) -> Result<Vec<SseCollabFileEvent>, AdapterError> {
        self.bridge.recent_collab_files(limit)
    }

    /// Runs a live loopback PQ UDP (`XQF2 -> XQF3`) chat and chunked BLAKE3 file transfer into
    /// this mirror's SSE event ring and returns the telemetry report.
    pub fn bridge_pq_collab_loopback(
        &self,
        channel: &str,
        message: &str,
        filename: &str,
        payload: &[u8],
    ) -> Result<PqCollabBridgeReport, AdapterError> {
        run_pq_collab_loopback_into_bridge(&self.bridge, channel, message, filename, payload)
    }

    /// Stops the live loopback web bridge worker thread cleanly.
    pub fn stop(&mut self) {
        self.bridge.stop();
    }
}

impl Drop for LiveWorkstationWebMirror {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpStream};
    use std::time::Duration;

    use interlinked_core::json::parse_json;
    use interlinked_dispatch::{render_view_html, view_node_to_json};

    use super::*;

    type TestResult = Result<(), AdapterError>;

    const TEST_WIDTH: u32 = 1024;
    const TEST_HEIGHT: u32 = 600;
    const REMOTE_PEER_KEY: [u8; 32] = [0xC3; 32];

    fn send_http(addr: SocketAddr, request: &str) -> Result<(String, String), AdapterError> {
        let mut stream = TcpStream::connect(addr)
            .map_err(|err| AdapterError::WebBridge(format!("connect failed: {err}")))?;
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .map_err(|err| AdapterError::WebBridge(err.to_string()))?;
        stream
            .write_all(request.as_bytes())
            .map_err(|err| AdapterError::WebBridge(err.to_string()))?;
        stream
            .flush()
            .map_err(|err| AdapterError::WebBridge(err.to_string()))?;
        let mut raw = String::new();
        stream
            .read_to_string(&mut raw)
            .map_err(|err| AdapterError::WebBridge(err.to_string()))?;
        let Some((head, body)) = raw.split_once("\r\n\r\n") else {
            return Err(AdapterError::WebBridge(
                "missing HTTP response header delimiter".to_string(),
            ));
        };
        Ok((head.to_string(), body.to_string()))
    }

    fn http_get(addr: SocketAddr, path: &str) -> Result<(String, String), AdapterError> {
        let host = format!("127.0.0.1:{}", addr.port());
        send_http(
            addr,
            &format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n"),
        )
    }

    fn http_post(
        addr: SocketAddr,
        path: &str,
        body: &str,
    ) -> Result<(String, String), AdapterError> {
        let host = format!("127.0.0.1:{}", addr.port());
        send_http(
            addr,
            &format!(
                "POST {path} HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
        )
    }

    fn json_idea_payload(title: &str) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("title".to_string(), JsonValue::Str(title.to_string()));
        map.insert(
            "summary".to_string(),
            JsonValue::Str("Captured from local HardwareLocal desktop".to_string()),
        );
        JsonValue::Object(map)
    }

    fn assert_initial_endpoints_match_desktop(
        mirror: &LiveWorkstationWebMirror,
        addr: SocketAddr,
    ) -> TestResult {
        let desktop_view = mirror.current_view()?;
        let expected_html = render_view_html(&desktop_view);
        let expected_json = view_node_to_json(&desktop_view);

        let (h_html, body_html) = http_get(addr, "/")?;
        assert!(h_html.starts_with("HTTP/1.1 200 OK"));
        assert_eq!(body_html, expected_html);
        assert!(body_html.contains("1: Code"));
        assert!(body_html.contains("data-il-route=\"command/capture_idea\""));
        assert!(body_html.contains("data-il-route=\"tab/studio\""));

        let (h_json, body_json) = http_get(addr, "/view.json")?;
        assert!(h_json.starts_with("HTTP/1.1 200 OK"));
        let parsed = parse_json(&body_json)
            .map_err(|err| AdapterError::WebBridge(format!("invalid view.json: {err}")))?;
        assert_eq!(parsed, expected_json);

        let (h_sse, body_sse) = http_get(addr, "/events")?;
        assert!(h_sse.starts_with("HTTP/1.1 200 OK"));
        assert!(h_sse.contains("text/event-stream"));
        assert!(body_sse.starts_with("id: 1\nevent: view\ndata: "));
        assert!(body_sse.contains("1: Code"));
        assert!(!mirror.is_pm_dirty());

        let doc_html = mirror.render_document_html("Interlinked Workstation")?;
        assert!(doc_html.starts_with("<!DOCTYPE html>"));
        assert!(doc_html.contains("new EventSource(eventsPath)"));
        assert!(doc_html.contains("data-il-route=\"tab/studio\""));
        Ok(())
    }

    fn assert_web_mutations_sync_desktop_and_web(
        mirror: &LiveWorkstationWebMirror,
        addr: SocketAddr,
    ) -> TestResult {
        let (h_cap, body_cap) = http_post(
            addr,
            "/action/command/capture_idea",
            "{\"title\":\"Live Mirror Idea\",\"summary\":\"From loopback web\"}",
        )?;
        assert!(h_cap.starts_with("HTTP/1.1 200 OK"));
        assert!(body_cap.contains("ideas=1 items=0 focus=0/3 pm_dirty=true"));
        assert!(mirror.is_pm_dirty());

        let (h_studio, body_studio) = http_post(addr, "/action/tab/studio", "{}")?;
        assert!(h_studio.starts_with("HTTP/1.1 200 OK"));
        assert!(body_studio.contains("6: Studio"));
        assert!(body_studio.contains("pm_dirty=true"));

        let desktop_after = mirror.current_view()?;
        let desktop_html = render_view_html(&desktop_after);
        let desktop_json = view_node_to_json(&desktop_after);

        let (h_html, web_html) = http_get(addr, "/")?;
        assert!(h_html.starts_with("HTTP/1.1 200 OK"));
        assert_eq!(web_html, desktop_html);
        assert!(web_html.contains("6: Studio"));
        assert!(web_html.contains("ideas=1 items=0 focus=0/3 pm_dirty=true"));

        let (h_json, web_json_raw) = http_get(addr, "/view.json")?;
        assert!(h_json.starts_with("HTTP/1.1 200 OK"));
        let web_json = parse_json(&web_json_raw)
            .map_err(|err| AdapterError::WebBridge(format!("invalid updated view.json: {err}")))?;
        assert_eq!(web_json, desktop_json);

        let (h_sse, web_sse) = http_get(addr, "/events")?;
        assert!(h_sse.starts_with("HTTP/1.1 200 OK"));
        assert!(web_sse.contains("6: Studio"));
        assert!(web_sse.contains("ideas=1 items=0 focus=0/3 pm_dirty=true"));
        Ok(())
    }

    fn assert_kill_switch_blocks_web_while_local_survives(
        mirror: &LiveWorkstationWebMirror,
        addr: SocketAddr,
    ) -> TestResult {
        // Remote web peer cannot invoke hardware-local-only kill switch route directly.
        let (h_remote_kill, _) = http_post(addr, "/action/share/kill_esc", "{}")?;
        assert!(h_remote_kill.starts_with("HTTP/1.1 403 Forbidden"));

        let epoch = mirror.trigger_esc_kill_switch();
        assert!(epoch >= 1);

        let (h_blocked, body_blocked) = http_post(
            addr,
            "/action/command/capture_idea",
            "{\"title\":\"Should Be Blocked\"}",
        )?;
        assert!(h_blocked.starts_with("HTTP/1.1 403 Forbidden"));
        assert!(body_blocked.contains("forbidden"));
        assert!(body_blocked.contains("ideas=1 items=0 focus=0/3 pm_dirty=true"));

        let local_out = mirror.apply_local_action(
            "command/capture_idea",
            json_idea_payload("Local HardwareLocal Idea"),
        );
        assert_eq!(local_out.status, RouteStatus::Ok);
        assert!(mirror.is_pm_dirty());

        let local_html = render_view_html(&local_out.view);
        assert!(local_html.contains("SHARE: REVOKED"));
        assert!(local_html.contains("ideas=2 items=0 focus=0/3 pm_dirty=true"));

        let (h_after, web_after) = http_get(addr, "/view.json")?;
        assert!(h_after.starts_with("HTTP/1.1 200 OK"));
        assert!(web_after.contains("SHARE: REVOKED"));
        assert!(web_after.contains("ideas=2 items=0 focus=0/3 pm_dirty=true"));
        Ok(())
    }

    #[test]
    fn live_workstation_web_mirror_syncs_real_six_tab_app_and_enforces_esc_kill_switch()
    -> TestResult {
        let mut mirror = LiveWorkstationWebMirror::start(TEST_WIDTH, TEST_HEIGHT, REMOTE_PEER_KEY)?;
        let addr = mirror.addr();

        assert_initial_endpoints_match_desktop(&mirror, addr)?;
        assert_web_mutations_sync_desktop_and_web(&mirror, addr)?;
        assert_kill_switch_blocks_web_while_local_survives(&mirror, addr)?;

        mirror.stop();
        Ok(())
    }

    fn http_get_with_last_event_id(
        addr: SocketAddr,
        last_event_id: u64,
    ) -> Result<(String, String), AdapterError> {
        let host = format!("127.0.0.1:{}", addr.port());
        send_http(
            addr,
            &format!(
                "GET /events HTTP/1.1\r\nHost: {host}\r\nLast-Event-ID: {last_event_id}\r\n\r\n"
            ),
        )
    }

    fn extract_sse_ids(body: &str) -> Vec<u64> {
        body.lines()
            .filter_map(|line| line.strip_prefix("id: "))
            .filter_map(|raw| raw.trim().parse::<u64>().ok())
            .collect()
    }

    fn assert_local_and_remote_chat_recorded(
        mirror: &LiveWorkstationWebMirror,
        addr: SocketAddr,
    ) -> TestResult {
        let local_msg = mirror.post_local_chat("desktop", "ready")?;
        assert_eq!(local_msg.sender, "desktop");
        assert_eq!(local_msg.text, "ready");
        assert!(local_msg.is_local);

        let (h_chat, body_chat) = http_post(addr, "/chat", r#"{"sender":"browser","text":"hi"}"#)?;
        assert!(h_chat.starts_with("HTTP/1.1 200 OK"));
        let parsed_chat = parse_json(&body_chat)
            .map_err(|err| AdapterError::WebBridge(format!("invalid /chat json: {err}")))?;
        assert_eq!(
            parsed_chat.get("ok").and_then(JsonValue::as_bool),
            Some(true)
        );
        assert_eq!(
            parsed_chat.get("sender").and_then(JsonValue::as_str),
            Some("browser")
        );
        assert_eq!(
            parsed_chat.get("text").and_then(JsonValue::as_str),
            Some("hi")
        );
        assert_eq!(
            parsed_chat.get("is_local").and_then(JsonValue::as_bool),
            Some(false)
        );

        let recent = mirror.recent_chat(10)?;
        assert_eq!(recent.len(), 2);
        assert_eq!(recent[0].sender, "desktop");
        assert_eq!(recent[0].text, "ready");
        assert!(recent[0].is_local);
        assert_eq!(recent[1].sender, "browser");
        assert_eq!(recent[1].text, "hi");
        assert!(!recent[1].is_local);
        Ok(())
    }

    fn assert_last_event_id_replay_and_origin_guard(addr: SocketAddr) -> Result<u64, AdapterError> {
        let (h_initial, body_initial) = http_get(addr, "/events")?;
        assert!(h_initial.starts_with("HTTP/1.1 200 OK"));
        assert!(body_initial.contains("event: view\n"));
        assert!(body_initial.contains("event: chat\n"));
        let initial_ids = extract_sse_ids(&body_initial);
        assert!(initial_ids.len() >= 3);
        let prev_id = initial_ids.last().copied().unwrap_or(0);
        assert!(prev_id > 0);

        let (h_next_chat, _) =
            http_post(addr, "/chat", r#"{"sender":"browser","text":"follow-up"}"#)?;
        assert!(h_next_chat.starts_with("HTTP/1.1 200 OK"));

        let (h_replay, body_replay) = http_get_with_last_event_id(addr, prev_id)?;
        assert!(h_replay.starts_with("HTTP/1.1 200 OK"));
        assert_eq!(extract_sse_ids(&body_replay), vec![prev_id + 1]);
        assert!(body_replay.contains("event: chat\n"));
        assert!(body_replay.contains("follow-up"));
        assert!(!body_replay.contains("ready"));

        let host = format!("127.0.0.1:{}", addr.port());
        let evil_body = r#"{"sender":"attacker","text":"csrf"}"#;
        let (h_evil, _) = send_http(
            addr,
            &format!(
                "POST /chat HTTP/1.1\r\nHost: {host}\r\nOrigin: https://evil.example\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{evil_body}",
                evil_body.len()
            ),
        )?;
        assert!(h_evil.starts_with("HTTP/1.1 403 Forbidden"));
        Ok(prev_id + 1)
    }

    fn assert_kill_switch_revokes_remote_chat_and_emits_sse(
        mirror: &LiveWorkstationWebMirror,
        addr: SocketAddr,
        before_kill_id: u64,
    ) -> TestResult {
        let epoch = mirror.trigger_esc_kill_switch();
        assert!(epoch >= 1);

        let (h_revoked_sse, body_revoked_sse) = http_get_with_last_event_id(addr, before_kill_id)?;
        assert!(h_revoked_sse.starts_with("HTTP/1.1 200 OK"));
        assert!(body_revoked_sse.contains("event: revoked\n"));
        assert!(body_revoked_sse.contains(r#""revoked":true"#));

        let (h_remote_after_kill, _) = http_post(
            addr,
            "/chat",
            r#"{"sender":"browser","text":"blocked-after-esc"}"#,
        )?;
        assert!(h_remote_after_kill.starts_with("HTTP/1.1 403 Forbidden"));

        let local_after_kill = mirror.post_local_chat("desktop", "still-alive")?;
        assert!(local_after_kill.is_local);
        assert_eq!(local_after_kill.text, "still-alive");

        let final_recent = mirror.recent_chat(10)?;
        assert_eq!(
            final_recent.last().map(|m| m.text.as_str()),
            Some("still-alive")
        );
        assert!(!final_recent.iter().any(|m| m.text == "blocked-after-esc"));
        Ok(())
    }

    #[test]
    fn live_workstation_web_mirror_supports_chat_last_event_id_replay_and_revoked_sse() -> TestResult
    {
        let mut mirror = LiveWorkstationWebMirror::start(TEST_WIDTH, TEST_HEIGHT, REMOTE_PEER_KEY)?;
        let addr = mirror.addr();

        assert_local_and_remote_chat_recorded(&mirror, addr)?;
        let before_kill_id = assert_last_event_id_replay_and_origin_guard(addr)?;
        assert_kill_switch_revokes_remote_chat_and_emits_sse(&mirror, addr, before_kill_id)?;

        mirror.stop();
        Ok(())
    }

    fn assert_collab_mirror_endpoints(
        mirror: &LiveWorkstationWebMirror,
        addr: SocketAddr,
        expected_hex: &str,
    ) -> TestResult {
        let files = mirror.recent_collab_files(16)?;
        assert!(files.len() >= 3);
        assert_eq!(files[0].stage, "offered");
        assert!(files.iter().any(|f| f.stage == "chunk"));
        let last_file = files
            .last()
            .ok_or_else(|| AdapterError::WebBridge("missing completed collab file".to_string()))?;
        assert_eq!(last_file.stage, "completed");
        assert!(last_file.verified_root);
        assert_eq!(last_file.blake3_hex, expected_hex);

        let (h_sse, body_sse) = http_get(addr, "/events")?;
        assert!(h_sse.starts_with("HTTP/1.1 200 OK"));
        assert!(body_sse.contains("event: chat\n"));
        assert!(body_sse.contains("pq udp verified chat"));
        assert!(body_sse.contains("event: collab_file\n"));
        assert!(body_sse.contains(expected_hex));

        let (h_replay, body_replay) = http_get_with_last_event_id(addr, 1)?;
        assert!(h_replay.starts_with("HTTP/1.1 200 OK"));
        assert!(body_replay.contains("event: chat\n"));
        assert!(body_replay.contains("event: collab_file\n"));
        assert!(!body_replay.contains("event: view\n"));

        let (h_files, body_files) = http_get(addr, "/collab/files")?;
        assert!(h_files.starts_with("HTTP/1.1 200 OK"));
        let parsed = parse_json(&body_files)
            .map_err(|err| AdapterError::WebBridge(format!("invalid /collab/files: {err}")))?;
        let arr = parsed
            .get("files")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| AdapterError::WebBridge("missing files array".to_string()))?;
        assert_eq!(arr.len(), files.len());
        Ok(())
    }

    #[test]
    fn live_workstation_web_mirror_bridges_pq_collab_sse_and_enforces_kill_switch() -> TestResult {
        use std::time::Instant;

        use interlinked_platform_adapters::{
            PqCollabBridgeState, build_bridge_collab_session, ingest_pq_collab_frame,
        };
        use interlinked_surface_proto::{CollabSenderController, seal_collab_frame};

        let mut mirror = LiveWorkstationWebMirror::start(TEST_WIDTH, TEST_HEIGHT, REMOTE_PEER_KEY)?;
        let addr = mirror.addr();
        let payload: Vec<u8> = (0..9_000usize)
            .map(|i| ((i * 17 + 11) % 251) as u8)
            .collect();

        let report = mirror.bridge_pq_collab_loopback(
            "collab-room",
            "pq udp verified chat",
            "release.bin",
            &payload,
        )?;
        assert_eq!(report.chat_events, 1);
        assert!(report.file_events >= 3);
        assert_eq!(report.verified_files, 1);
        assert_eq!(report.blake3_hex.len(), 64);
        assert!(report.datagrams_sent >= 10);
        assert!(report.post_revoke_rejected);

        assert_collab_mirror_endpoints(&mirror, addr, &report.blake3_hex)?;

        // Trigger hardware Esc kill-switch and verify subsequent PQ collab frames fail closed.
        let epoch = mirror.trigger_esc_kill_switch();
        assert!(epoch >= 1);
        let session_key = [0xD1; 32];
        let peer_id = [0xD2; 32];
        let mut state = PqCollabBridgeState::with_initial_epoch([0xD3; 32], 1);
        let mut sender = CollabSenderController::new(peer_id);
        let blocked = sender.build_chat(1_000, "collab-room", "after-esc-blocked")?;
        let mut sealer = build_bridge_collab_session(&session_key);
        let sealed = seal_collab_frame(&blocked, &mut sealer, Instant::now())?;
        let (ev, reply) =
            ingest_pq_collab_frame(&mirror.bridge, &mut state, &sealed, &session_key, &peer_id)?;
        assert_eq!(ev, CollabEvent::RejectedByKillSwitch);
        assert!(reply.is_none());
        assert!(
            !mirror
                .recent_chat(10)?
                .iter()
                .any(|m| m.text == "after-esc-blocked")
        );

        mirror.stop();
        Ok(())
    }
}
