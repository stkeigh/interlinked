//! Live post-quantum UDP collaborative session bridge feeding `CollabHostController`
//! events directly into [`DualPlaceWebBridge`]'s loopback [`SseEventRing`].
//!
//! Combines [`drongo_mesh::PqSessionTransport`] (`XQF2` 4-flight PQ handshake -> `XQF3`
//! authenticated UDP fragments) with capability-minted chunked BLAKE3 file transfers,
//! `event: chat` / `event: collab_file` / `event: revoked` SSE emission, and fail-closed
//! hardware `Esc` kill-switch enforcement.

use std::collections::BTreeMap;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use drongo_mesh::{FragmentCookies, MeshUdpSocket, PqSessionTransport};
use interlinked_crypto::{AgilePeerKeypair, SessionCipher, blake3_hash, blake3_keyed, ct_eq};
use interlinked_mesh_auth::Session;
use interlinked_model::FocusEpoch;
use interlinked_surface_proto::{
    CollabEvent, CollabFrame, CollabHostController, CollabSenderController, TransferCapability,
    open_collab_frame, seal_collab_frame,
};

use crate::{AdapterError, DualPlaceWebBridge};

const MAX_BRIDGE_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_BRIDGE_CHUNK_SIZE: usize = 4_096;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const LOOPBACK_COOKIE_KEY: [u8; 32] = [0xC9; 32];
const LOOPBACK_HOST_SEED: [u8; 32] = [0x62; 32];
const LOOPBACK_SENDER_SEED: [u8; 32] = [0x51; 32];
const LOOPBACK_TRANSFER_MASTER: [u8; 32] = [0x9A; 32];
const LOOPBACK_FRAG_COOKIES: FragmentCookies = FragmentCookies {
    echo: [0x31; 8],
    ret: [0x42; 8],
};

/// Mutable host-side collaborative bridge state pairing a [`CollabHostController`] with
/// per-transfer metadata (`(filename, total_chunks)`) for structured SSE reporting.
#[derive(Debug, Clone)]
pub struct PqCollabBridgeState {
    host: CollabHostController,
    transfers: BTreeMap<u64, (String, u32)>,
}

impl PqCollabBridgeState {
    /// Wraps an initialized [`CollabHostController`] with an empty transfer metadata map.
    #[must_use]
    pub fn new(host: CollabHostController) -> Self {
        Self {
            host,
            transfers: BTreeMap::new(),
        }
    }

    /// Creates a new bridge state keyed with `transfer_secret` at `initial_epoch`.
    #[must_use]
    pub fn with_initial_epoch(transfer_secret: [u8; 32], initial_epoch: u64) -> Self {
        Self::new(CollabHostController::new(
            transfer_secret,
            FocusEpoch::new(initial_epoch),
        ))
    }

    /// Borrows the underlying [`CollabHostController`].
    #[must_use]
    pub const fn host(&self) -> &CollabHostController {
        &self.host
    }

    /// Returns mutable access to the underlying [`CollabHostController`].
    #[must_use]
    pub fn host_mut(&mut self) -> &mut CollabHostController {
        &mut self.host
    }
}

/// Telemetry summary returned by [`run_pq_collab_loopback_into_bridge`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqCollabBridgeReport {
    pub chat_events: usize,
    pub file_events: usize,
    pub verified_files: usize,
    pub blake3_hex: String,
    pub datagrams_sent: usize,
    pub post_revoke_rejected: bool,
}

/// Builds a symmetric bridge [`Session`] bound to `session_key` for interoperability with
/// [`ingest_pq_collab_frame`].
#[must_use]
pub fn build_bridge_collab_session(session_key: &[u8; 32]) -> Session {
    let cipher = SessionCipher::new(*session_key, *session_key, *session_key);
    Session::with_default_policy(cipher, Instant::now())
}

/// Opens a sealed [`CollabFrame`], enforces the bridge's hardware `Esc` kill-switch fail-closed,
/// dispatches the frame to `state.host`, maps the resulting [`CollabEvent`] into `bridge`'s
/// loopback SSE event ring, and seals any synthesized [`CollabFrame::FileAck`] reply.
pub fn ingest_pq_collab_frame<M: Send + 'static>(
    bridge: &DualPlaceWebBridge<M>,
    state: &mut PqCollabBridgeState,
    sealed_bytes: &[u8],
    session_key: &[u8; 32],
    peer_id: &[u8; 32],
) -> Result<(CollabEvent, Option<Vec<u8>>), AdapterError> {
    if bridge.is_kill_switch_revoked() {
        let _ = state.host.trigger_esc_kill_switch();
    }

    let now = Instant::now();
    let mut rx_sess = build_bridge_collab_session(session_key);
    let frame = open_collab_frame(sealed_bytes, &mut rx_sess, now)?;

    let meta = extract_frame_meta(&frame);
    let (event, reply) = state.host.handle_remote_frame(frame)?;

    if let Some((transfer_id, filename, total_chunks)) = meta.offer
        && matches!(event, CollabEvent::FileAccepted { .. })
    {
        state
            .transfers
            .insert(transfer_id, (filename, total_chunks));
    }

    emit_collab_event_to_bridge(bridge, state, &event, meta.chat, peer_id)?;

    let sealed_reply = match reply {
        Some(ref ack_frame) => {
            let mut tx_sess = build_bridge_collab_session(session_key);
            Some(seal_collab_frame(ack_frame, &mut tx_sess, now)?)
        }
        None => None,
    };

    Ok((event, sealed_reply))
}

struct ExtractedFrameMeta {
    chat: Option<(String, String)>,
    offer: Option<(u64, String, u32)>,
}

fn extract_frame_meta(frame: &CollabFrame) -> ExtractedFrameMeta {
    match frame {
        CollabFrame::Chat(msg) => ExtractedFrameMeta {
            chat: Some((msg.channel.clone(), msg.body.clone())),
            offer: None,
        },
        CollabFrame::FileOffer(offer) => {
            let chunk_size = u64::from(offer.chunk_size.max(1));
            let total_chunks = if offer.total_bytes == 0 {
                0
            } else {
                u32::try_from(offer.total_bytes.div_ceil(chunk_size)).unwrap_or(u32::MAX)
            };
            ExtractedFrameMeta {
                chat: None,
                offer: Some((offer.transfer_id, offer.filename.clone(), total_chunks)),
            }
        }
        CollabFrame::FileChunk(_) | CollabFrame::FileAck(_) => ExtractedFrameMeta {
            chat: None,
            offer: None,
        },
    }
}

fn emit_collab_event_to_bridge<M: Send + 'static>(
    bridge: &DualPlaceWebBridge<M>,
    state: &PqCollabBridgeState,
    event: &CollabEvent,
    chat_meta: Option<(String, String)>,
    peer_id: &[u8; 32],
) -> Result<(), AdapterError> {
    match event {
        CollabEvent::ChatRecorded { channel, .. } => {
            if let Some((ch, body)) = chat_meta {
                let sender = if ch.is_empty() {
                    format!("pq-{}", short_hex(peer_id))
                } else {
                    ch
                };
                let _ = bridge.post_remote_chat(&sender, &body)?;
            } else {
                let _ = bridge.ingest_collab_event(event, Some(channel), None, 0)?;
            }
        }
        CollabEvent::FileAccepted { transfer_id, .. }
        | CollabEvent::FileChunkAccepted { transfer_id, .. } => {
            let (filename_hint, total_chunks) = lookup_transfer_meta(state, *transfer_id);
            let _ = bridge.ingest_collab_event(event, filename_hint, None, total_chunks)?;
        }
        CollabEvent::FileCompleted {
            transfer_id,
            root_blake3,
            ..
        } => {
            let (filename_hint, total_chunks) = lookup_transfer_meta(state, *transfer_id);
            let digest_bytes = state
                .host
                .state()
                .completed_file(*transfer_id)
                .map(|completed| blake3_hash(&completed.bytes))
                .unwrap_or(*root_blake3);
            if !ct_eq(&digest_bytes, root_blake3) {
                return Err(AdapterError::MeshProtocol(
                    "completed file BLAKE3 mismatch before SSE emission".to_string(),
                ));
            }
            let hex = hex_encode(&digest_bytes);
            let _ = bridge.ingest_collab_event(event, filename_hint, Some(&hex), total_chunks)?;
        }
        CollabEvent::FileAckReceived(ack) => {
            let (filename_hint, total_chunks) = lookup_transfer_meta(state, ack.transfer_id);
            let _ = bridge.ingest_collab_event(event, filename_hint, None, total_chunks)?;
        }
        CollabEvent::RejectedByKillSwitch => {
            let _ = bridge.ingest_collab_event(event, None, None, 0)?;
        }
    }
    Ok(())
}

fn lookup_transfer_meta(state: &PqCollabBridgeState, transfer_id: u64) -> (Option<&str>, u32) {
    match state.transfers.get(&transfer_id) {
        Some((name, total)) => (Some(name.as_str()), *total),
        None => (None, 0),
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn short_hex(bytes: &[u8; 32]) -> String {
    hex_encode(&bytes[..4])
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(1)
}

/// Spawns two loopback [`MeshUdpSocket`] endpoints, negotiates a real 4-flight `XQF2 -> XQF3`
/// [`PqSessionTransport`] session, sends a PQ-encrypted chat message and capability-minted
/// chunked BLAKE3 file transfer, ingests every event into `bridge`'s SSE event ring, and
/// confirms post-kill-switch rejection on an isolated host latch (leaving `bridge` alive).
pub fn run_pq_collab_loopback_into_bridge<M: Send + 'static>(
    bridge: &DualPlaceWebBridge<M>,
    channel: &str,
    message: &str,
    filename: &str,
    payload: &[u8],
) -> Result<PqCollabBridgeReport, AdapterError> {
    let payload_len_u64 = u64::try_from(payload.len()).unwrap_or(u64::MAX);
    if payload_len_u64 > MAX_BRIDGE_FILE_BYTES {
        return Err(AdapterError::MeshProtocol(
            "loopback payload exceeds 16 MiB bridge cap".to_string(),
        ));
    }

    let host_sock = MeshUdpSocket::bind_loopback()
        .map_err(|err| AdapterError::MeshProtocol(err.to_string()))?;
    let host_addr = host_sock
        .local_addr()
        .map_err(|err| AdapterError::MeshProtocol(err.to_string()))?;
    let sender_sock = MeshUdpSocket::bind_loopback()
        .map_err(|err| AdapterError::MeshProtocol(err.to_string()))?;

    let sender_channel = channel.to_string();
    let sender_message = message.to_string();
    let sender_filename = filename.to_string();
    let sender_payload = payload.to_vec();

    let sender_handle = thread::Builder::new()
        .name("pq-collab-loopback-sender".to_string())
        .spawn(move || {
            run_loopback_sender(
                sender_sock,
                host_addr,
                &sender_channel,
                &sender_message,
                &sender_filename,
                &sender_payload,
            )
        })
        .map_err(|err| AdapterError::MeshProtocol(format!("spawn sender failed: {err}")))?;

    let host_out = run_loopback_host(bridge, host_sock)?;
    let sender_out = sender_handle
        .join()
        .map_err(|_| AdapterError::MeshProtocol("sender thread panicked".to_string()))??;

    let post_revoke_rejected = verify_isolated_post_revoke_rejection()?;
    Ok(PqCollabBridgeReport {
        chat_events: host_out.chat_events,
        file_events: host_out.file_events,
        verified_files: usize::from(sender_out.verified_root && host_out.verified_files == 1),
        blake3_hex: host_out.blake3_hex,
        datagrams_sent: host_out
            .datagrams_sent
            .saturating_add(sender_out.datagrams_sent),
        post_revoke_rejected,
    })
}

struct HostLoopbackOut {
    chat_events: usize,
    file_events: usize,
    verified_files: usize,
    blake3_hex: String,
    datagrams_sent: usize,
}

struct SenderLoopbackOut {
    verified_root: bool,
    datagrams_sent: usize,
}

fn run_loopback_host<M: Send + 'static>(
    bridge: &DualPlaceWebBridge<M>,
    host_sock: MeshUdpSocket,
) -> Result<HostLoopbackOut, AdapterError> {
    let host_keys = AgilePeerKeypair::from_seed(&LOOPBACK_HOST_SEED);
    let mut transport = PqSessionTransport::handshake_responder_xqf2(
        host_sock,
        &host_keys,
        &LOOPBACK_COOKIE_KEY,
        LOOPBACK_FRAG_COOKIES,
        HANDSHAKE_TIMEOUT,
    )
    .map_err(|err| AdapterError::MeshProtocol(err.to_string()))?;

    let session_key = transport.session_key();
    let peer_id = transport.peer_id();
    let transfer_secret = blake3_keyed(&LOOPBACK_TRANSFER_MASTER, &session_key);
    let mut state = PqCollabBridgeState::new(CollabHostController::new(
        transfer_secret,
        FocusEpoch::new(1),
    ));

    let transfer_id = state.host_mut().alloc_transfer_id();
    let cap = state
        .host_mut()
        .mint_file_transfer_cap(MAX_BRIDGE_FILE_BYTES)?;
    send_cap_grant(&mut transport, transfer_id, &cap)?;

    pump_host_frames(bridge, &mut transport, &mut state, &session_key, &peer_id)
}

fn pump_host_frames<M: Send + 'static>(
    bridge: &DualPlaceWebBridge<M>,
    transport: &mut PqSessionTransport,
    state: &mut PqCollabBridgeState,
    session_key: &[u8; 32],
    peer_id: &[u8; 32],
) -> Result<HostLoopbackOut, AdapterError> {
    let mut chat_events = 0usize;
    let mut file_events = 0usize;
    let mut verified_files = 0usize;
    let mut blake3_hex = String::new();

    loop {
        let frame_bytes = transport
            .recv_authenticated_payload(IO_TIMEOUT)
            .map_err(|err| AdapterError::MeshProtocol(err.to_string()))?;
        let raw_frame = CollabFrame::decode(&frame_bytes)?;
        let mut sealer = build_bridge_collab_session(session_key);
        let sealed_for_bridge = seal_collab_frame(&raw_frame, &mut sealer, Instant::now())?;

        let (event, sealed_reply) =
            ingest_pq_collab_frame(bridge, state, &sealed_for_bridge, session_key, peer_id)?;

        if let Some(reply_bytes) = sealed_reply {
            let mut opener = build_bridge_collab_session(session_key);
            let ack_frame = open_collab_frame(&reply_bytes, &mut opener, Instant::now())?;
            let encoded_ack = ack_frame.encode()?;
            let _ = transport
                .send_authenticated_payload(&encoded_ack)
                .map_err(|err| AdapterError::MeshProtocol(err.to_string()))?;
        }

        match event {
            CollabEvent::ChatRecorded { .. } => {
                chat_events = chat_events.saturating_add(1);
            }
            CollabEvent::FileAccepted { .. } | CollabEvent::FileChunkAccepted { .. } => {
                file_events = file_events.saturating_add(1);
            }
            CollabEvent::FileCompleted {
                transfer_id,
                root_blake3,
                ..
            } => {
                file_events = file_events.saturating_add(1);
                verified_files = verified_files.saturating_add(1);
                let _ = state.host_mut().take_completed_file(transfer_id);
                blake3_hex = hex_encode(&root_blake3);
                break;
            }
            CollabEvent::FileAckReceived(_) | CollabEvent::RejectedByKillSwitch => break,
        }
    }

    Ok(HostLoopbackOut {
        chat_events,
        file_events,
        verified_files,
        blake3_hex,
        datagrams_sent: transport.datagrams_sent(),
    })
}

fn send_cap_grant(
    transport: &mut PqSessionTransport,
    transfer_id: u64,
    cap: &TransferCapability,
) -> Result<(), AdapterError> {
    let mut out = Vec::with_capacity(88);
    out.extend_from_slice(&transfer_id.to_le_bytes());
    out.extend_from_slice(&cap.focus_epoch.raw().to_le_bytes());
    out.extend_from_slice(&(u64::try_from(cap.max_bytes).unwrap_or(u64::MAX)).to_le_bytes());
    out.extend_from_slice(&cap.token_id);
    out.extend_from_slice(&cap.mac);
    let _ = transport
        .send_authenticated_payload(&out)
        .map_err(|err| AdapterError::MeshProtocol(err.to_string()))?;
    Ok(())
}

fn recv_cap_grant(
    transport: &mut PqSessionTransport,
) -> Result<(u64, TransferCapability), AdapterError> {
    let raw = transport
        .recv_authenticated_payload(IO_TIMEOUT)
        .map_err(|err| AdapterError::MeshProtocol(err.to_string()))?;
    if raw.len() != 88 {
        return Err(AdapterError::MeshProtocol(
            "malformed loopback capability grant".to_string(),
        ));
    }
    let transfer_id = u64::from_le_bytes(
        raw[0..8]
            .try_into()
            .map_err(|_| AdapterError::MeshProtocol("bad transfer_id".to_string()))?,
    );
    let epoch = u64::from_le_bytes(
        raw[8..16]
            .try_into()
            .map_err(|_| AdapterError::MeshProtocol("bad focus_epoch".to_string()))?,
    );
    let max_bytes_u64 = u64::from_le_bytes(
        raw[16..24]
            .try_into()
            .map_err(|_| AdapterError::MeshProtocol("bad max_bytes".to_string()))?,
    );
    let max_bytes = usize::try_from(max_bytes_u64).unwrap_or(usize::MAX);
    let token_id: [u8; 32] = raw[24..56]
        .try_into()
        .map_err(|_| AdapterError::MeshProtocol("bad token_id".to_string()))?;
    let mac: [u8; 32] = raw[56..88]
        .try_into()
        .map_err(|_| AdapterError::MeshProtocol("bad mac".to_string()))?;
    Ok((
        transfer_id,
        TransferCapability {
            token_id,
            focus_epoch: FocusEpoch::new(epoch),
            max_bytes,
            mac,
        },
    ))
}

fn run_loopback_sender(
    sender_sock: MeshUdpSocket,
    host_addr: std::net::SocketAddr,
    channel: &str,
    message: &str,
    filename: &str,
    payload: &[u8],
) -> Result<SenderLoopbackOut, AdapterError> {
    let sender_keys = AgilePeerKeypair::from_seed(&LOOPBACK_SENDER_SEED);
    let sender_key_id = sender_keys.identity().key_id;
    let mut transport = PqSessionTransport::handshake_initiator_xqf2(
        sender_sock,
        host_addr,
        &sender_keys,
        LOOPBACK_FRAG_COOKIES,
        HANDSHAKE_TIMEOUT,
    )
    .map_err(|err| AdapterError::MeshProtocol(err.to_string()))?;

    let (transfer_id, cap) = recv_cap_grant(&mut transport)?;
    let mut sender = CollabSenderController::new(sender_key_id);

    let chat_frame = sender.build_chat(now_unix_ms(), channel, message)?;
    let _ = transport
        .send_authenticated_payload(&chat_frame.encode()?)
        .map_err(|err| AdapterError::MeshProtocol(err.to_string()))?;

    let chunk_size = (payload.len() / 2).clamp(1, MAX_BRIDGE_CHUNK_SIZE);
    let frames =
        sender.build_file_transfer_frames(transfer_id, filename, payload, chunk_size, cap)?;
    let mut verified_root = false;

    for frame in frames {
        let _ = transport
            .send_authenticated_payload(&frame.encode()?)
            .map_err(|err| AdapterError::MeshProtocol(err.to_string()))?;
        let ack_raw = transport
            .recv_authenticated_payload(IO_TIMEOUT)
            .map_err(|err| AdapterError::MeshProtocol(err.to_string()))?;
        let CollabFrame::FileAck(ack) = CollabFrame::decode(&ack_raw)? else {
            return Err(AdapterError::MeshProtocol(
                "expected FileAck reply from loopback host".to_string(),
            ));
        };
        if ack.verified_root {
            verified_root = true;
        }
    }

    Ok(SenderLoopbackOut {
        verified_root,
        datagrams_sent: transport.datagrams_sent(),
    })
}

fn verify_isolated_post_revoke_rejection() -> Result<bool, AdapterError> {
    let mut host = CollabHostController::new([0x77; 32], FocusEpoch::new(1));
    let _ = host.trigger_esc_kill_switch();
    let mut sender = CollabSenderController::new([0x88; 32]);
    let blocked_chat = sender.build_chat(now_unix_ms(), "general", "must-be-rejected")?;
    let (event, reply) = host.handle_remote_frame(blocked_chat)?;
    Ok(event == CollabEvent::RejectedByKillSwitch && reply.is_none())
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpStream};
    use std::sync::{Arc, Mutex};

    use interlinked_core::json::{JsonValue, parse_json};
    use interlinked_dispatch::{
        AgentGrantFlags, DispatchRouter, InputOrigin, Principal, RoutePolicy, ViewNode,
    };

    use super::*;
    use crate::WebBridgeConfig;

    type TestResult = Result<(), AdapterError>;

    #[derive(Default)]
    struct DummyModel;

    fn start_test_bridge() -> Result<DualPlaceWebBridge<DummyModel>, AdapterError> {
        let mut router = DispatchRouter::new(|_m: &DummyModel| ViewNode::Text {
            value: "collab-bridge-test".to_string(),
        });
        router.register(
            "noop",
            RoutePolicy::read_only(),
            |_m: &mut DummyModel, _req| Ok("ok".to_string()),
        );
        let shared = Arc::new(Mutex::new((DummyModel, router)));
        let remote = Principal::new(
            [0x44; 32],
            2,
            InputOrigin::RemotePeer {
                peer_key_id: [0x44; 32],
            },
            AgentGrantFlags::WRITE_FS,
        );
        DualPlaceWebBridge::start(shared, WebBridgeConfig::loopback_default(remote))
    }

    fn http_get(
        addr: SocketAddr,
        path: &str,
        last_event_id: Option<u64>,
    ) -> Result<(String, String), AdapterError> {
        let mut stream = TcpStream::connect(addr)
            .map_err(|err| AdapterError::WebBridge(format!("connect failed: {err}")))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let host = format!("127.0.0.1:{}", addr.port());
        let extra = last_event_id
            .map(|id| format!("Last-Event-ID: {id}\r\n"))
            .unwrap_or_default();
        let req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n{extra}\r\n");
        stream
            .write_all(req.as_bytes())
            .map_err(|err| AdapterError::WebBridge(err.to_string()))?;
        let mut raw = String::new();
        stream
            .read_to_string(&mut raw)
            .map_err(|err| AdapterError::WebBridge(err.to_string()))?;
        let Some((head, body)) = raw.split_once("\r\n\r\n") else {
            return Err(AdapterError::WebBridge(
                "missing HTTP delimiter".to_string(),
            ));
        };
        Ok((head.to_string(), body.to_string()))
    }

    fn assert_sse_and_replay(addr: SocketAddr, expected_hex: &str) -> TestResult {
        let (h_sse, body_sse) = http_get(addr, "/events", None)?;
        assert!(h_sse.starts_with("HTTP/1.1 200 OK"));
        assert!(body_sse.contains("event: chat\n"));
        assert!(body_sse.contains("shipping verified spec"));
        assert!(body_sse.contains("event: collab_file\n"));
        assert!(body_sse.contains(r#""stage":"offered""#));
        assert!(body_sse.contains(r#""stage":"chunk""#));
        assert!(body_sse.contains(r#""stage":"completed""#));
        assert!(body_sse.contains(r#""verified_root":true"#));
        assert!(body_sse.contains(expected_hex));

        let (h_replay, body_replay) = http_get(addr, "/events", Some(1))?;
        assert!(h_replay.starts_with("HTTP/1.1 200 OK"));
        assert!(!body_replay.contains("event: view\n"));
        assert!(body_replay.contains("event: chat\n"));
        assert!(body_replay.contains("event: collab_file\n"));
        Ok(())
    }

    fn assert_collab_files_endpoint(addr: SocketAddr, expected_hex: &str) -> TestResult {
        let (h_files, body_files) = http_get(addr, "/collab/files", None)?;
        assert!(h_files.starts_with("HTTP/1.1 200 OK"));
        let parsed = parse_json(&body_files)
            .map_err(|err| AdapterError::WebBridge(format!("invalid /collab/files: {err}")))?;
        let arr = parsed
            .get("files")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| AdapterError::WebBridge("missing files array".to_string()))?;
        assert!(arr.len() >= 3);
        let completed = arr
            .last()
            .ok_or_else(|| AdapterError::WebBridge("missing completed file entry".to_string()))?;
        assert_eq!(
            completed.get("stage").and_then(JsonValue::as_str),
            Some("completed")
        );
        assert_eq!(
            completed.get("verified_root").and_then(JsonValue::as_bool),
            Some(true)
        );
        assert_eq!(
            completed.get("blake3_hex").and_then(JsonValue::as_str),
            Some(expected_hex)
        );
        Ok(())
    }

    #[test]
    fn pq_collab_loopback_streams_chat_and_verified_file_events_to_sse_and_json() -> TestResult {
        let mut bridge = start_test_bridge()?;
        let addr = bridge.local_addr();
        let payload: Vec<u8> = (0..10_000usize)
            .map(|i| ((i * 31 + 3) % 251) as u8)
            .collect();
        let expected_hex = hex_encode(&blake3_hash(&payload));

        let report = run_pq_collab_loopback_into_bridge(
            &bridge,
            "design",
            "shipping verified spec",
            "spec.bin",
            &payload,
        )?;
        assert_eq!(report.chat_events, 1);
        assert!(report.file_events >= 3);
        assert_eq!(report.verified_files, 1);
        assert_eq!(report.blake3_hex, expected_hex);
        assert!(report.datagrams_sent >= 10);
        assert!(report.post_revoke_rejected);
        assert!(!bridge.is_kill_switch_revoked());

        assert_sse_and_replay(addr, &expected_hex)?;
        assert_collab_files_endpoint(addr, &expected_hex)?;

        bridge.stop();
        Ok(())
    }

    #[test]
    fn bridge_kill_switch_rejects_subsequent_pq_collab_frames_fail_closed() -> TestResult {
        let mut bridge = start_test_bridge()?;
        let session_key = [0xAA; 32];
        let peer_id = [0xBB; 32];
        let mut state =
            PqCollabBridgeState::new(CollabHostController::new([0xCC; 32], FocusEpoch::new(1)));
        let mut sender = CollabSenderController::new(peer_id);

        // Before Esc kill-switch: chat frame succeeds.
        let ok_chat = sender.build_chat(now_unix_ms(), "ops", "before-esc")?;
        let mut s1 = build_bridge_collab_session(&session_key);
        let sealed_ok = seal_collab_frame(&ok_chat, &mut s1, Instant::now())?;
        let (ev_ok, _) =
            ingest_pq_collab_frame(&bridge, &mut state, &sealed_ok, &session_key, &peer_id)?;
        assert!(matches!(ev_ok, CollabEvent::ChatRecorded { .. }));

        // Trigger hardware Esc kill-switch on the bridge.
        let epoch = bridge.trigger_esc_kill_switch()?;
        assert!(epoch >= 1);

        let blocked_chat = sender.build_chat(now_unix_ms(), "ops", "after-esc")?;
        let mut s2 = build_bridge_collab_session(&session_key);
        let sealed_blocked = seal_collab_frame(&blocked_chat, &mut s2, Instant::now())?;
        let (ev_blocked, reply) =
            ingest_pq_collab_frame(&bridge, &mut state, &sealed_blocked, &session_key, &peer_id)?;
        assert_eq!(ev_blocked, CollabEvent::RejectedByKillSwitch);
        assert!(reply.is_none());
        assert!(state.host().is_revoked());

        let recent = bridge.recent_chat(10)?;
        assert_eq!(recent.len(), 1);
        assert_eq!(recent[0].text, "before-esc");

        bridge.stop();
        Ok(())
    }
}
