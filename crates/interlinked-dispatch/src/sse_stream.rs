//! Ring-1 Sans-I/O Server-Sent Events (SSE) ring buffer, wire framing, and
//! bounded chat fan-out model.
//!
//! Zero filesystem, network, or process dependencies; compiles cleanly to `wasm32-wasip1`.

use std::collections::{BTreeMap, VecDeque};

use interlinked_core::json::JsonValue;

use crate::policy_gate::DispatchError;
use crate::router::{ViewNode, view_node_to_json};

/// Maximum number of SSE events (and chat messages) retained in an [`SseEventRing`].
pub const MAX_SSE_RING_EVENTS: usize = 128;

/// Maximum number of collaborative file-transfer progress events retained in an [`SseEventRing`].
pub const MAX_SSE_FILE_HISTORY: usize = 64;

/// Maximum UTF-8 byte length permitted for a sanitized chat message text field.
pub const MAX_CHAT_TEXT_BYTES: usize = 512;

/// Maximum UTF-8 byte length permitted for a sanitized chat sender field.
pub const MAX_CHAT_SENDER_BYTES: usize = 64;

const MAX_FILE_STAGE_BYTES: usize = 32;
const MAX_FILE_NAME_BYTES: usize = 128;
const MAX_FILE_BLAKE3_HEX_BYTES: usize = 64;

/// Discriminant for events emitted over the loopback SSE stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SseEventKind {
    ViewSnapshot,
    ChatMessage,
    CollabFileTransfer,
    KillSwitchRevoked,
}

impl SseEventKind {
    /// Returns the wire `event:` name for this SSE event kind.
    #[must_use]
    pub const fn as_event_name(self) -> &'static str {
        match self {
            Self::ViewSnapshot => "view",
            Self::ChatMessage => "chat",
            Self::CollabFileTransfer => "collab_file",
            Self::KillSwitchRevoked => "revoked",
        }
    }
}

/// Strips `\r`, `\n`, `\0`, and all Unicode control characters, trims surrounding
/// whitespace, and truncates safely at a UTF-8 character boundary to `<= max_bytes`.
#[must_use]
pub fn sanitize_chat_field(raw: &str, max_bytes: usize) -> String {
    let filtered: String = raw
        .chars()
        .filter(|&ch| ch != '\r' && ch != '\n' && ch != '\0' && !ch.is_control())
        .collect();
    let trimmed = filtered.trim();
    if trimmed.len() <= max_bytes {
        return trimmed.to_string();
    }
    let mut out = String::with_capacity(max_bytes);
    for ch in trimmed.chars() {
        if out.len().saturating_add(ch.len_utf8()) > max_bytes {
            break;
        }
        out.push(ch);
    }
    out
}

/// Sanitized chat message stored in [`SseEventRing`] and streamed as `event: chat`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseChatMessage {
    pub id: u64,
    pub sender: String,
    pub text: String,
    pub is_local: bool,
}

impl SseChatMessage {
    /// Serializes this chat message into a canonical [`JsonValue`] object.
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert(
            "id".to_string(),
            JsonValue::Int(i64::try_from(self.id).unwrap_or(i64::MAX)),
        );
        map.insert("sender".to_string(), JsonValue::Str(self.sender.clone()));
        map.insert("text".to_string(), JsonValue::Str(self.text.clone()));
        map.insert("is_local".to_string(), JsonValue::Bool(self.is_local));
        JsonValue::Object(map)
    }
}

/// Validated collaborative file-transfer progress event stored in [`SseEventRing`]
/// and streamed as `event: collab_file`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseCollabFileEvent {
    pub id: u64,
    pub transfer_id: u64,
    pub stage: String,
    pub filename: String,
    pub bytes: usize,
    pub chunk_index: u32,
    pub total_chunks: u32,
    pub blake3_hex: String,
    pub verified_root: bool,
}

impl SseCollabFileEvent {
    /// Serializes this file-transfer event into a canonical [`JsonValue`] object.
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert(
            "id".to_string(),
            JsonValue::Int(i64::try_from(self.id).unwrap_or(i64::MAX)),
        );
        map.insert(
            "transfer_id".to_string(),
            JsonValue::Int(i64::try_from(self.transfer_id).unwrap_or(i64::MAX)),
        );
        map.insert("stage".to_string(), JsonValue::Str(self.stage.clone()));
        map.insert(
            "filename".to_string(),
            JsonValue::Str(self.filename.clone()),
        );
        map.insert(
            "bytes".to_string(),
            JsonValue::Int(i64::try_from(self.bytes).unwrap_or(i64::MAX)),
        );
        map.insert(
            "chunk_index".to_string(),
            JsonValue::Int(i64::from(self.chunk_index)),
        );
        map.insert(
            "total_chunks".to_string(),
            JsonValue::Int(i64::from(self.total_chunks)),
        );
        map.insert(
            "blake3_hex".to_string(),
            JsonValue::Str(self.blake3_hex.clone()),
        );
        map.insert(
            "verified_root".to_string(),
            JsonValue::Bool(self.verified_root),
        );
        JsonValue::Object(map)
    }
}

fn validate_collab_file_fields(
    stage: &str,
    filename: &str,
    blake3_hex: &str,
) -> Result<(), DispatchError> {
    let stage_ok = !stage.is_empty()
        && stage.len() <= MAX_FILE_STAGE_BYTES
        && stage
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-');
    if !stage_ok {
        return Err(DispatchError::InvalidIntent(
            "collab file stage must be 1..=32 lowercase ASCII/digit/'_'/'-' bytes".to_string(),
        ));
    }
    if filename.len() > MAX_FILE_NAME_BYTES || filename.chars().any(char::is_control) {
        return Err(DispatchError::InvalidIntent(
            "collab file filename exceeds 128 bytes or contains control characters".to_string(),
        ));
    }
    if blake3_hex.len() > MAX_FILE_BLAKE3_HEX_BYTES || blake3_hex.chars().any(char::is_control) {
        return Err(DispatchError::InvalidIntent(
            "collab file blake3_hex exceeds 64 bytes or contains control characters".to_string(),
        ));
    }
    if !blake3_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(DispatchError::InvalidIntent(
            "collab file blake3_hex must contain only ASCII hex characters".to_string(),
        ));
    }
    Ok(())
}

/// Single event entry recorded inside [`SseEventRing`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseEventRecord {
    pub id: u64,
    pub kind: SseEventKind,
    pub payload_json: String,
}

impl SseEventRecord {
    /// Formats this event for the HTTP `text/event-stream` wire format, stripping any
    /// `\r`/`\n` bytes from `payload_json` so SSE framing injection is impossible.
    #[must_use]
    pub fn format_wire(&self) -> String {
        let single_line_payload: String = self
            .payload_json
            .chars()
            .filter(|&ch| ch != '\r' && ch != '\n')
            .collect();
        format!(
            "id: {}\nevent: {}\ndata: {}\n\n",
            self.id,
            self.kind.as_event_name(),
            single_line_payload
        )
    }
}

/// Bounded FIFO SSE event ring supporting monotonic event IDs, `Last-Event-ID` replay,
/// sanitized chat history, validated file-transfer progress, and hardware kill-switch notices.
#[derive(Debug, Clone)]
pub struct SseEventRing {
    events: VecDeque<SseEventRecord>,
    chat: VecDeque<SseChatMessage>,
    files: VecDeque<SseCollabFileEvent>,
    next_id: u64,
}

impl Default for SseEventRing {
    fn default() -> Self {
        Self::new()
    }
}

impl SseEventRing {
    /// Creates an empty [`SseEventRing`] whose first assigned event ID is `1`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            events: VecDeque::new(),
            chat: VecDeque::new(),
            files: VecDeque::new(),
            next_id: 1,
        }
    }

    /// Returns the most recently assigned event ID, or `0` if no events have been pushed.
    #[must_use]
    pub fn latest_id(&self) -> u64 {
        self.next_id.saturating_sub(1)
    }

    /// Serializes `view` as compact single-line JSON and appends a [`SseEventKind::ViewSnapshot`]
    /// record, evicting the oldest record if the ring exceeds [`MAX_SSE_RING_EVENTS`].
    pub fn push_view(&mut self, view: &ViewNode) -> SseEventRecord {
        let payload_json = view_node_to_json(view).to_compact_string();
        self.push_record(SseEventKind::ViewSnapshot, payload_json)
    }

    /// Sanitizes `sender` and `text`, rejects empty values with [`DispatchError::PolicyDenied`],
    /// and appends both a [`SseChatMessage`] and a [`SseEventKind::ChatMessage`] record.
    pub fn push_chat(
        &mut self,
        sender: &str,
        text: &str,
        is_local: bool,
    ) -> Result<(SseEventRecord, SseChatMessage), DispatchError> {
        let clean_sender = sanitize_chat_field(sender, MAX_CHAT_SENDER_BYTES);
        if clean_sender.is_empty() {
            return Err(DispatchError::PolicyDenied(
                "chat sender must not be empty".to_string(),
            ));
        }
        let clean_text = sanitize_chat_field(text, MAX_CHAT_TEXT_BYTES);
        if clean_text.is_empty() {
            return Err(DispatchError::PolicyDenied(
                "chat text must not be empty".to_string(),
            ));
        }

        let id = self.allocate_id();
        let message = SseChatMessage {
            id,
            sender: clean_sender,
            text: clean_text,
            is_local,
        };
        let payload_json = message.to_json().to_compact_string();
        let record = SseEventRecord {
            id,
            kind: SseEventKind::ChatMessage,
            payload_json,
        };

        self.chat.push_back(message.clone());
        while self.chat.len() > MAX_SSE_RING_EVENTS {
            let _ = self.chat.pop_front();
        }
        self.push_existing_record(record.clone());
        Ok((record, message))
    }

    /// Validates collaborative file-transfer progress metadata, rejects control characters,
    /// invalid stages, or oversized fields with [`DispatchError::InvalidIntent`], and appends
    /// both a [`SseCollabFileEvent`] (capped at [`MAX_SSE_FILE_HISTORY`]) and a
    /// [`SseEventKind::CollabFileTransfer`] record.
    #[allow(clippy::too_many_arguments)]
    pub fn push_collab_file_event(
        &mut self,
        transfer_id: u64,
        stage: &str,
        filename: &str,
        bytes: usize,
        chunk_index: u32,
        total_chunks: u32,
        blake3_hex: &str,
        verified_root: bool,
    ) -> Result<(SseEventRecord, SseCollabFileEvent), DispatchError> {
        validate_collab_file_fields(stage, filename, blake3_hex)?;

        let id = self.allocate_id();
        let event = SseCollabFileEvent {
            id,
            transfer_id,
            stage: stage.to_string(),
            filename: filename.to_string(),
            bytes,
            chunk_index,
            total_chunks,
            blake3_hex: blake3_hex.to_ascii_lowercase(),
            verified_root,
        };
        let payload_json = event.to_json().to_compact_string();
        let record = SseEventRecord {
            id,
            kind: SseEventKind::CollabFileTransfer,
            payload_json,
        };

        self.files.push_back(event.clone());
        while self.files.len() > MAX_SSE_FILE_HISTORY {
            let _ = self.files.pop_front();
        }
        self.push_existing_record(record.clone());
        Ok((record, event))
    }

    /// Appends a [`SseEventKind::KillSwitchRevoked`] event carrying `{"revoked":true,"epoch":<epoch>}`.
    pub fn push_kill_switch_revoked(&mut self, epoch: u64) -> SseEventRecord {
        let payload_json = format!(r#"{{"revoked":true,"epoch":{epoch}}}"#);
        self.push_record(SseEventKind::KillSwitchRevoked, payload_json)
    }

    /// Returns buffered events in ascending ID order for SSE replay.
    ///
    /// - When `last_event_id` is `Some(last_id)`: returns all buffered events with `e.id > last_id`.
    /// - When `last_event_id` is `None`: returns the newest [`SseEventKind::ViewSnapshot`] (if any)
    ///   plus every subsequent buffered event, or all buffered events if no view snapshot exists.
    #[must_use]
    pub fn events_since(&self, last_event_id: Option<u64>) -> Vec<SseEventRecord> {
        if let Some(last_id) = last_event_id {
            return self
                .events
                .iter()
                .filter(|ev| ev.id > last_id)
                .cloned()
                .collect();
        }
        if let Some(last_view_idx) = self
            .events
            .iter()
            .rposition(|ev| ev.kind == SseEventKind::ViewSnapshot)
        {
            return self.events.iter().skip(last_view_idx).cloned().collect();
        }
        self.events.iter().cloned().collect()
    }

    /// Returns up to `limit` most recent chat messages in ascending chronological order.
    #[must_use]
    pub fn recent_chat(&self, limit: usize) -> Vec<SseChatMessage> {
        if limit == 0 {
            return Vec::new();
        }
        let skip = self.chat.len().saturating_sub(limit);
        self.chat.iter().skip(skip).cloned().collect()
    }

    /// Returns up to `limit` most recent collaborative file-transfer events in ascending
    /// chronological order.
    #[must_use]
    pub fn recent_file_events(&self, limit: usize) -> Vec<SseCollabFileEvent> {
        if limit == 0 {
            return Vec::new();
        }
        let skip = self.files.len().saturating_sub(limit);
        self.files.iter().skip(skip).cloned().collect()
    }

    fn allocate_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        id
    }

    fn push_record(&mut self, kind: SseEventKind, payload_json: String) -> SseEventRecord {
        let id = self.allocate_id();
        let record = SseEventRecord {
            id,
            kind,
            payload_json,
        };
        self.push_existing_record(record.clone());
        record
    }

    fn push_existing_record(&mut self, record: SseEventRecord) {
        self.events.push_back(record);
        while self.events.len() > MAX_SSE_RING_EVENTS {
            let _ = self.events.pop_front();
        }
    }
}

#[cfg(test)]
mod tests {
    use interlinked_core::json::parse_json;

    use super::*;

    fn sample_view(label: &str) -> ViewNode {
        ViewNode::Text {
            value: label.to_string(),
        }
    }

    fn seed_mixed_ring() -> Result<SseEventRing, DispatchError> {
        let mut ring = SseEventRing::new();
        assert_eq!(ring.latest_id(), 0);
        assert!(ring.events_since(None).is_empty());

        let v1 = ring.push_view(&sample_view("v1"));
        assert_eq!(v1.id, 1);
        assert_eq!(v1.kind, SseEventKind::ViewSnapshot);
        assert_eq!(v1.kind.as_event_name(), "view");

        let (c1, m1) = ring.push_chat("desktop", "hello", true)?;
        assert_eq!(c1.id, 2);
        assert_eq!(m1.id, 2);
        assert_eq!(c1.kind, SseEventKind::ChatMessage);
        assert_eq!(c1.kind.as_event_name(), "chat");

        let v2 = ring.push_view(&sample_view("v2"));
        assert_eq!(v2.id, 3);

        let (c2, _m2) = ring.push_chat("browser", "world", false)?;
        assert_eq!(c2.id, 4);

        let rev = ring.push_kill_switch_revoked(7);
        assert_eq!(rev.id, 5);
        assert_eq!(rev.kind, SseEventKind::KillSwitchRevoked);
        assert_eq!(rev.kind.as_event_name(), "revoked");
        assert_eq!(rev.payload_json, r#"{"revoked":true,"epoch":7}"#);
        assert_eq!(ring.latest_id(), 5);
        Ok(ring)
    }

    #[test]
    fn monotonic_ids_and_events_since_semantics() -> Result<(), DispatchError> {
        let ring = seed_mixed_ring()?;

        // events_since(None) yields latest ViewSnapshot (id=3) plus subsequent events (4, 5).
        let initial_ids: Vec<u64> = ring.events_since(None).iter().map(|e| e.id).collect();
        assert_eq!(initial_ids, vec![3, 4, 5]);

        // events_since(Some(id)) yields strictly newer events in ascending order.
        let after_2: Vec<u64> = ring.events_since(Some(2)).iter().map(|e| e.id).collect();
        assert_eq!(after_2, vec![3, 4, 5]);

        let after_4: Vec<u64> = ring.events_since(Some(4)).iter().map(|e| e.id).collect();
        assert_eq!(after_4, vec![5]);

        assert!(ring.events_since(Some(5)).is_empty());
        assert!(ring.events_since(Some(99)).is_empty());
        Ok(())
    }

    #[test]
    fn ring_eviction_caps_events_and_chat_at_max() -> Result<(), DispatchError> {
        let mut ring = SseEventRing::new();
        let total = MAX_SSE_RING_EVENTS + 25;
        for idx in 1..=total {
            let _ = ring.push_chat("bot", &format!("msg-{idx}"), true)?;
        }

        assert_eq!(ring.latest_id(), total as u64);
        let all_events = ring.events_since(Some(0));
        assert_eq!(all_events.len(), MAX_SSE_RING_EVENTS);
        let expected_first_id = (total - MAX_SSE_RING_EVENTS + 1) as u64;
        assert_eq!(all_events.first().map(|e| e.id), Some(expected_first_id));
        assert_eq!(all_events.last().map(|e| e.id), Some(total as u64));

        let recent_all = ring.recent_chat(MAX_SSE_RING_EVENTS + 50);
        assert_eq!(recent_all.len(), MAX_SSE_RING_EVENTS);
        assert_eq!(recent_all.first().map(|m| m.id), Some(expected_first_id));
        assert_eq!(recent_all.last().map(|m| m.id), Some(total as u64));

        let recent_three = ring.recent_chat(3);
        assert_eq!(
            recent_three.iter().map(|m| m.id).collect::<Vec<_>>(),
            vec![(total - 2) as u64, (total - 1) as u64, total as u64]
        );
        assert!(ring.recent_chat(0).is_empty());
        Ok(())
    }

    #[test]
    fn format_wire_strips_crlf_injection() {
        let rec = SseEventRecord {
            id: 42,
            kind: SseEventKind::ChatMessage,
            payload_json: "{\"text\":\"hi\r\nevent: revoked\ndata: fake\"}".to_string(),
        };
        let wire = rec.format_wire();
        assert_eq!(
            wire,
            "id: 42\nevent: chat\ndata: {\"text\":\"hievent: revokeddata: fake\"}\n\n"
        );
        // Exactly 3 header/data lines plus the trailing blank separator.
        let lines: Vec<&str> = wire.split('\n').collect();
        assert_eq!(lines.len(), 5);
        assert_eq!(lines[0], "id: 42");
        assert_eq!(lines[1], "event: chat");
        assert!(lines[2].starts_with("data: "));
        assert_eq!(lines[3], "");
        assert_eq!(lines[4], "");
    }

    #[test]
    fn sanitize_chat_field_strips_controls_and_truncates_utf8_safely() {
        let dirty = "  \x00hello\r\n\t\x1bworld  ";
        assert_eq!(sanitize_chat_field(dirty, 64), "helloworld");

        // Multi-byte UTF-8: each 'é' is 2 bytes, each '🦀' is 4 bytes.
        let utf8 = "é🦀é";
        assert_eq!(sanitize_chat_field(utf8, 1), "");
        assert_eq!(sanitize_chat_field(utf8, 2), "é");
        assert_eq!(sanitize_chat_field(utf8, 5), "é");
        assert_eq!(sanitize_chat_field(utf8, 6), "é🦀");
        assert_eq!(sanitize_chat_field(utf8, 8), "é🦀é");
    }

    #[test]
    fn empty_or_control_only_chat_is_rejected_and_json_roundtrips() -> Result<(), DispatchError> {
        let mut ring = SseEventRing::new();

        assert!(matches!(
            ring.push_chat("", "hi", true),
            Err(DispatchError::PolicyDenied(_))
        ));
        assert!(matches!(
            ring.push_chat("   \r\n\0\t  ", "hi", true),
            Err(DispatchError::PolicyDenied(_))
        ));
        assert!(matches!(
            ring.push_chat("desktop", "", false),
            Err(DispatchError::PolicyDenied(_))
        ));
        assert!(matches!(
            ring.push_chat("desktop", " \n\r\x07 ", false),
            Err(DispatchError::PolicyDenied(_))
        ));
        assert_eq!(ring.latest_id(), 0);

        let (rec, msg) = ring.push_chat("  desk\r\ntop ", "  ready\0! ", true)?;
        assert_eq!(msg.sender, "desktop");
        assert_eq!(msg.text, "ready!");
        assert!(msg.is_local);
        assert_eq!(rec.id, 1);

        let parsed = parse_json(&rec.payload_json)
            .map_err(|err| DispatchError::InvalidIntent(err.to_string()))?;
        assert_eq!(parsed, msg.to_json());
        assert_eq!(parsed.get("id").and_then(JsonValue::as_i64), Some(1));
        assert_eq!(
            parsed.get("sender").and_then(JsonValue::as_str),
            Some("desktop")
        );
        assert_eq!(
            parsed.get("text").and_then(JsonValue::as_str),
            Some("ready!")
        );
        assert_eq!(
            parsed.get("is_local").and_then(JsonValue::as_bool),
            Some(true)
        );
        Ok(())
    }

    #[test]
    fn collab_file_event_roundtrips_and_replays_over_last_event_id() -> Result<(), DispatchError> {
        let mut ring = SseEventRing::new();
        let _ = ring.push_view(&sample_view("home"));
        let digest = "A1B2".repeat(16);
        let (rec, ev) =
            ring.push_collab_file_event(42, "completed", "notes.md", 1024, 2, 2, &digest, true)?;

        assert_eq!(rec.id, 2);
        assert_eq!(rec.kind, SseEventKind::CollabFileTransfer);
        assert_eq!(rec.kind.as_event_name(), "collab_file");
        assert_eq!(ev.id, 2);
        assert_eq!(ev.transfer_id, 42);
        assert_eq!(ev.stage, "completed");
        assert_eq!(ev.filename, "notes.md");
        assert_eq!(ev.bytes, 1024);
        assert_eq!(ev.chunk_index, 2);
        assert_eq!(ev.total_chunks, 2);
        assert_eq!(ev.blake3_hex, digest.to_ascii_lowercase());
        assert!(ev.verified_root);

        let replay = ring.events_since(Some(1));
        assert_eq!(replay.len(), 1);
        let wire = replay[0].format_wire();
        assert!(wire.starts_with("id: 2\nevent: collab_file\ndata: "));
        assert!(wire.contains(r#""verified_root":true"#));

        let parsed = parse_json(&rec.payload_json)
            .map_err(|err| DispatchError::InvalidIntent(err.to_string()))?;
        assert_eq!(parsed, ev.to_json());
        Ok(())
    }

    #[test]
    fn collab_file_history_evicts_at_max_and_preserves_chronological_order()
    -> Result<(), DispatchError> {
        let mut ring = SseEventRing::new();
        let total = MAX_SSE_FILE_HISTORY + 17;
        for idx in 1..=total {
            let _ =
                ring.push_collab_file_event(idx as u64, "chunk", "data.bin", idx, 0, 1, "", false)?;
        }

        assert_eq!(ring.recent_file_events(0).len(), 0);
        let all = ring.recent_file_events(total + 10);
        assert_eq!(all.len(), MAX_SSE_FILE_HISTORY);
        let expected_first = (total - MAX_SSE_FILE_HISTORY + 1) as u64;
        assert_eq!(all.first().map(|e| e.transfer_id), Some(expected_first));
        assert_eq!(all.last().map(|e| e.transfer_id), Some(total as u64));

        let last_two = ring.recent_file_events(2);
        assert_eq!(
            last_two.iter().map(|e| e.transfer_id).collect::<Vec<_>>(),
            vec![(total - 1) as u64, total as u64]
        );
        Ok(())
    }

    #[test]
    fn collab_file_event_rejects_invalid_stage_controls_and_oversized_fields() {
        let mut ring = SseEventRing::new();
        let too_long_stage = "a".repeat(MAX_FILE_STAGE_BYTES + 1);
        let too_long_name = "f".repeat(MAX_FILE_NAME_BYTES + 1);
        let too_long_hex = "a".repeat(MAX_FILE_BLAKE3_HEX_BYTES + 1);

        let invalid_cases = [
            ("", "ok.txt", ""),
            ("Offered", "ok.txt", ""),
            ("bad stage", "ok.txt", ""),
            ("bad\nstage", "ok.txt", ""),
            (too_long_stage.as_str(), "ok.txt", ""),
            ("offered", "bad\r\nname.txt", ""),
            ("offered", "bad\0name.txt", ""),
            ("offered", too_long_name.as_str(), ""),
            ("completed", "ok.txt", "zz"),
            ("completed", "ok.txt", "ab\ncd"),
            ("completed", "ok.txt", too_long_hex.as_str()),
        ];

        for (stage, name, hex) in invalid_cases {
            assert!(
                matches!(
                    ring.push_collab_file_event(1, stage, name, 10, 0, 1, hex, false),
                    Err(DispatchError::InvalidIntent(_))
                ),
                "expected rejection for stage={stage:?} name={name:?} hex={hex:?}"
            );
        }
        assert_eq!(ring.latest_id(), 0);
        assert!(ring.recent_file_events(10).is_empty());
    }
}
