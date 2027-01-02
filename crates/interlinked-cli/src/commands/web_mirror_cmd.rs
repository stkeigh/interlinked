#![forbid(unsafe_code)]
//! `interlinked web-mirror` — Loopback-only live HTTP/1.1 + SSE mirror of [`mia_gui::WorkstationApp`]
//! backed by Ring-1's declarative [`interlinked_dispatch::DispatchRouter`].
//!
//! Enforces strict loopback binding (`ip.is_loopback()`), `Host` and `Origin` DNS-rebinding guards,
//! a `16 KiB` request body ceiling, fail-closed `InputOrigin::RemotePeer` authorization, and
//! automatic off-root/in-repo PM persistence on dirty mutations.

#[cfg(feature = "mia-gui")]
use std::collections::BTreeMap;
#[cfg(feature = "mia-gui")]
use std::io::{BufRead, BufReader, Read, Write};
use std::net::SocketAddr;
#[cfg(feature = "mia-gui")]
use std::net::{TcpListener, TcpStream};
#[cfg(feature = "mia-gui")]
use std::path::Path;
#[cfg(feature = "mia-gui")]
use std::time::Duration;

use interlinked_core::json::JsonValue;
#[cfg(feature = "mia-gui")]
use interlinked_core::json::parse_json;
#[cfg(feature = "mia-gui")]
use interlinked_crypto::blake3_hash;
#[cfg(feature = "mia-gui")]
use interlinked_dispatch::{
    AgentGrantFlags, DispatchRouter, InputOrigin, MAX_SSE_RING_EVENTS, Principal, RouteRequest,
    RouteStatus, SseEventRing, render_view_document_html, view_node_to_json,
};

#[cfg(feature = "mia-gui")]
use super::gui_cmd::hydrate_tabbed_workstation_app_with_options;
use super::gui_cmd::{GuiTabChoice, parse_gui_tab};
#[cfg(feature = "mia-gui")]
use super::gui_view::persist_pm_if_dirty;
use super::protocol_spine::j_obj;
#[cfg(feature = "mia-gui")]
use super::protocol_spine::j_usize;
use super::{fail_err, fail_usage, next_flag_val, resolve_target};

const DEFAULT_BIND_ADDR: &str = "127.0.0.1:0";
#[cfg(feature = "mia-gui")]
const DEFAULT_MIRROR_WIDTH: u32 = 1280;
#[cfg(feature = "mia-gui")]
const DEFAULT_MIRROR_HEIGHT: u32 = 720;
#[cfg(feature = "mia-gui")]
const MAX_HEADER_BYTES: usize = 16_384;
#[cfg(feature = "mia-gui")]
const MAX_DISPATCH_BODY_BYTES: usize = 16_384;
#[cfg(feature = "mia-gui")]
const SOCKET_IO_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, PartialEq, Eq)]
struct WebMirrorCliArgs {
    target: Option<String>,
    off_root: bool,
    bind: String,
    tab: GuiTabChoice,
    max_requests: Option<usize>,
    as_json: bool,
}

#[cfg(feature = "mia-gui")]
#[derive(Debug, Clone, PartialEq, Eq)]
struct WebMirrorSummary {
    bind_addr: String,
    requests_served: usize,
    dispatches_applied: usize,
    pm_auto_saves: usize,
    chat_messages: usize,
    active_tab: String,
    off_root: bool,
}

pub(crate) fn cmd_web_mirror(args: &[String]) -> i32 {
    let parsed = match parse_web_mirror_args(args) {
        Ok(p) => p,
        Err(msg) => return fail_usage(&msg),
    };
    let bind_addr = match parse_loopback_bind(&parsed.bind) {
        Ok(addr) => addr,
        Err(msg) => return emit_mirror_error(&msg, parsed.as_json),
    };
    let root = resolve_target(parsed.target.as_deref());
    run_web_mirror_for_cfg(&root, bind_addr, &parsed)
}

fn parse_web_mirror_args(args: &[String]) -> Result<WebMirrorCliArgs, String> {
    let mut target = None;
    let mut off_root = false;
    let mut bind = DEFAULT_BIND_ADDR.to_string();
    let mut tab = GuiTabChoice::default();
    let mut max_requests = None;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target" => target = Some(next_flag_val(args, &mut i, "--target")?.to_string()),
            "--off-root" => off_root = true,
            "--bind" => {
                let raw = next_flag_val(args, &mut i, "--bind")?.trim();
                if raw.is_empty() {
                    return Err("--bind requires a non-empty loopback socket address".to_string());
                }
                bind = raw.to_string();
            }
            "--tab" => tab = parse_gui_tab(next_flag_val(args, &mut i, "--tab")?)?,
            "--max-requests" => {
                let raw = next_flag_val(args, &mut i, "--max-requests")?;
                let count = raw
                    .parse::<usize>()
                    .ok()
                    .filter(|&n| n >= 1)
                    .ok_or_else(|| format!("invalid --max-requests '{raw}' (expected >= 1)"))?;
                max_requests = Some(count);
            }
            "--json" => as_json = true,
            other => return Err(format!("unknown option '{other}' for web-mirror")),
        }
        i += 1;
    }

    Ok(WebMirrorCliArgs {
        target,
        off_root,
        bind,
        tab,
        max_requests,
        as_json,
    })
}

fn parse_loopback_bind(raw: &str) -> Result<SocketAddr, String> {
    let addr: SocketAddr = raw
        .parse()
        .map_err(|err| format!("invalid --bind address '{raw}': {err}"))?;
    if !addr.ip().is_loopback() {
        return Err(format!(
            "web-mirror refuses non-loopback bind '{addr}' (only 127.0.0.1 or [::1] allowed)"
        ));
    }
    Ok(addr)
}

#[cfg(any(feature = "mia-gui", test))]
fn is_loopback_host_value(raw_host: &str) -> bool {
    let host = raw_host.trim();
    if host.is_empty() || host.contains('@') || host.contains('/') || host.contains('\\') {
        return false;
    }
    if let Some(rest) = host.strip_prefix("[::1]") {
        return rest.is_empty() || is_valid_colon_port(rest);
    }
    let (name, port_opt) = match host.split_once(':') {
        Some((n, p)) => (n, Some(p)),
        None => (host, None),
    };
    if let Some(port) = port_opt
        && port.parse::<u16>().is_err()
    {
        return false;
    }
    name.eq_ignore_ascii_case("localhost") || name == "127.0.0.1"
}

#[cfg(any(feature = "mia-gui", test))]
fn is_valid_colon_port(rest: &str) -> bool {
    rest.strip_prefix(':')
        .is_some_and(|p| p.parse::<u16>().is_ok())
}

#[cfg(any(feature = "mia-gui", test))]
fn is_loopback_origin_value(raw_origin: &str) -> bool {
    let origin = raw_origin.trim();
    let Some(after_scheme) = origin.strip_prefix("http://") else {
        return false;
    };
    let authority = after_scheme.strip_suffix('/').unwrap_or(after_scheme);
    is_loopback_host_value(authority)
}

fn emit_mirror_error(msg: &str, as_json: bool) -> i32 {
    if as_json {
        let out = j_obj([
            ("ok", JsonValue::Bool(false)),
            ("error", JsonValue::Str(msg.to_string())),
        ]);
        println!("{}", out.to_pretty_string().trim_end());
        1
    } else {
        fail_err(msg)
    }
}

#[cfg(not(feature = "mia-gui"))]
fn run_web_mirror_for_cfg(
    _root: &std::path::Path,
    bind_addr: SocketAddr,
    args: &WebMirrorCliArgs,
) -> i32 {
    let msg = "web-mirror requires the 'mia-gui' feature (rebuild with `--features mia-gui`)";
    if args.as_json {
        let out = j_obj([
            ("ok", JsonValue::Bool(false)),
            ("featureEnabled", JsonValue::Bool(false)),
            ("bindAddr", JsonValue::Str(bind_addr.to_string())),
            ("activeTab", JsonValue::Str(args.tab.label().to_string())),
            ("offRoot", JsonValue::Bool(args.off_root)),
            ("error", JsonValue::Str(msg.to_string())),
        ]);
        println!("{}", out.to_pretty_string().trim_end());
        1
    } else {
        fail_err(msg)
    }
}

#[cfg(feature = "mia-gui")]
fn run_web_mirror_for_cfg(root: &Path, bind_addr: SocketAddr, args: &WebMirrorCliArgs) -> i32 {
    let listener = match TcpListener::bind(bind_addr) {
        Ok(l) => l,
        Err(err) => {
            return emit_mirror_error(
                &format!("failed binding web-mirror on {bind_addr}: {err}"),
                args.as_json,
            );
        }
    };
    if !args.as_json
        && args.max_requests.is_none()
        && let Ok(local) = listener.local_addr()
    {
        eprintln!("web-mirror listening on http://{local} (loopback-only)");
    }
    match serve_web_mirror_listener(listener, root, args, None) {
        Ok(summary) => {
            emit_mirror_summary(&summary, args.as_json);
            0
        }
        Err(msg) => emit_mirror_error(&msg, args.as_json),
    }
}

#[cfg(feature = "mia-gui")]
fn emit_mirror_summary(summary: &WebMirrorSummary, as_json: bool) {
    if as_json {
        let out = j_obj([
            ("ok", JsonValue::Bool(true)),
            ("bindAddr", JsonValue::Str(summary.bind_addr.clone())),
            ("requestsServed", j_usize(summary.requests_served)),
            ("dispatchesApplied", j_usize(summary.dispatches_applied)),
            ("pmAutoSaves", j_usize(summary.pm_auto_saves)),
            ("chatMessages", j_usize(summary.chat_messages)),
            ("activeTab", JsonValue::Str(summary.active_tab.clone())),
            ("offRoot", JsonValue::Bool(summary.off_root)),
        ]);
        println!("{}", out.to_pretty_string().trim_end());
    } else {
        println!(
            "web-mirror: bind={} | requests={} | dispatches={} | pm_auto_saves={} | chat={} | tab={}",
            summary.bind_addr,
            summary.requests_served,
            summary.dispatches_applied,
            summary.pm_auto_saves,
            summary.chat_messages,
            summary.active_tab
        );
    }
}

#[cfg(feature = "mia-gui")]
struct MirrorRuntime {
    app: mia_gui::WorkstationApp,
    pm_store_path: std::path::PathBuf,
    router: DispatchRouter<mia_gui::WorkstationApp>,
    sse_ring: SseEventRing,
    generation: u64,
    dispatches_applied: usize,
    pm_auto_saves: usize,
    chat_messages: usize,
}

#[cfg(feature = "mia-gui")]
fn serve_web_mirror_listener(
    listener: TcpListener,
    root: &Path,
    args: &WebMirrorCliArgs,
    home_override: Option<&Path>,
) -> Result<WebMirrorSummary, String> {
    let bound_addr = listener
        .local_addr()
        .map_err(|e| format!("failed resolving bound address: {e}"))?;
    if !bound_addr.ip().is_loopback() {
        return Err(format!("refusing non-loopback listener '{bound_addr}'"));
    }

    let hydrated = hydrate_tabbed_workstation_app_with_options(
        root,
        DEFAULT_MIRROR_WIDTH,
        DEFAULT_MIRROR_HEIGHT,
        args.tab,
        args.off_root,
        home_override,
    );
    let mut sse_ring = SseEventRing::new();
    let initial_view = hydrated.app.project_view_node();
    let _ = sse_ring.push_view(&initial_view);

    let mut state = MirrorRuntime {
        app: hydrated.app,
        pm_store_path: hydrated.pm_store_path,
        router: mia_gui::WorkstationApp::build_live_dispatch_router(),
        sse_ring,
        generation: 1,
        dispatches_applied: 0,
        pm_auto_saves: 0,
        chat_messages: 0,
    };

    let mut requests_served = 0usize;
    for incoming in listener.incoming() {
        let mut stream = incoming.map_err(|e| format!("web-mirror accept failed: {e}"))?;
        let _ = stream.set_read_timeout(Some(SOCKET_IO_TIMEOUT));
        let _ = stream.set_write_timeout(Some(SOCKET_IO_TIMEOUT));
        handle_connection(&mut stream, &mut state);
        requests_served = requests_served.saturating_add(1);
        if let Some(limit) = args.max_requests
            && requests_served >= limit
        {
            break;
        }
    }

    let active_tab = mia_gui::app_runner::overlays::tool_tab_title(state.app.focused_space());
    Ok(WebMirrorSummary {
        bind_addr: bound_addr.to_string(),
        requests_served,
        dispatches_applied: state.dispatches_applied,
        pm_auto_saves: state.pm_auto_saves,
        chat_messages: state.chat_messages,
        active_tab: active_tab.to_string(),
        off_root: args.off_root,
    })
}

#[cfg(feature = "mia-gui")]
struct ParsedHttpRequest {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

#[cfg(feature = "mia-gui")]
enum ReadReqError {
    BadRequest(&'static str),
    PayloadTooLarge,
}

#[cfg(feature = "mia-gui")]
fn read_http_request(stream: &mut TcpStream) -> Result<ParsedHttpRequest, ReadReqError> {
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    let first_bytes = reader
        .read_line(&mut request_line)
        .map_err(|_| ReadReqError::BadRequest("failed reading request line"))?;
    if first_bytes == 0 || first_bytes > MAX_HEADER_BYTES {
        return Err(ReadReqError::BadRequest("empty or oversized request line"));
    }

    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or(ReadReqError::BadRequest("missing HTTP method"))?
        .to_string();
    let raw_target = parts
        .next()
        .ok_or(ReadReqError::BadRequest("missing HTTP path"))?;
    let path = raw_target
        .split('?')
        .next()
        .unwrap_or(raw_target)
        .to_string();

    let headers = read_http_headers(&mut reader, first_bytes)?;
    let content_len = parse_content_length(&headers)?;
    if content_len > MAX_DISPATCH_BODY_BYTES {
        return Err(ReadReqError::PayloadTooLarge);
    }

    let mut body = vec![0u8; content_len];
    if content_len > 0 {
        reader
            .read_exact(&mut body)
            .map_err(|_| ReadReqError::BadRequest("truncated request body"))?;
    }

    Ok(ParsedHttpRequest {
        method,
        path,
        headers,
        body,
    })
}

#[cfg(feature = "mia-gui")]
fn read_http_headers<R: BufRead>(
    reader: &mut R,
    initial_bytes: usize,
) -> Result<BTreeMap<String, String>, ReadReqError> {
    let mut total_bytes = initial_bytes;
    let mut headers = BTreeMap::new();
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader
            .read_line(&mut line)
            .map_err(|_| ReadReqError::BadRequest("failed reading headers"))?;
        if n == 0 {
            break;
        }
        total_bytes = total_bytes.saturating_add(n);
        if total_bytes > MAX_HEADER_BYTES {
            return Err(ReadReqError::BadRequest("headers exceed 16 KiB limit"));
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }
    Ok(headers)
}

#[cfg(feature = "mia-gui")]
fn parse_content_length(headers: &BTreeMap<String, String>) -> Result<usize, ReadReqError> {
    let Some(raw) = headers.get("content-length") else {
        return Ok(0);
    };
    raw.trim()
        .parse::<usize>()
        .map_err(|_| ReadReqError::BadRequest("invalid Content-Length header"))
}

#[cfg(feature = "mia-gui")]
fn handle_connection(stream: &mut TcpStream, state: &mut MirrorRuntime) {
    let req = match read_http_request(stream) {
        Ok(r) => r,
        Err(ReadReqError::PayloadTooLarge) => {
            write_json_response(
                stream,
                "413 Payload Too Large",
                &j_obj([
                    ("ok", JsonValue::Bool(false)),
                    (
                        "error",
                        JsonValue::Str("request body exceeds 16 KiB limit".to_string()),
                    ),
                ]),
            );
            return;
        }
        Err(ReadReqError::BadRequest(msg)) => {
            write_json_response(
                stream,
                "400 Bad Request",
                &j_obj([
                    ("ok", JsonValue::Bool(false)),
                    ("error", JsonValue::Str(msg.to_string())),
                ]),
            );
            return;
        }
    };

    route_http_request(stream, state, &req);
}

#[cfg(feature = "mia-gui")]
fn route_http_request(stream: &mut TcpStream, state: &mut MirrorRuntime, req: &ParsedHttpRequest) {
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/") => serve_html_root(stream, state),
        ("GET", "/view.json") => serve_view_json(stream, state),
        ("GET", "/events") => serve_sse_events(stream, state, req),
        ("GET", "/collab/files") => serve_collab_files_get(stream, state),
        ("POST", "/collab/file") => serve_collab_file_post(stream, state, req),
        ("POST", "/dispatch") => serve_dispatch_post(stream, state, req, None),
        ("POST", "/chat") => serve_chat_post(stream, state, req),
        ("POST", path) if path.starts_with("/action/") => {
            let route = path.strip_prefix("/action/").unwrap_or("");
            serve_dispatch_post(stream, state, req, Some(route));
        }
        (
            _,
            "/" | "/view.json" | "/events" | "/dispatch" | "/chat" | "/collab/files"
            | "/collab/file",
        ) => {
            write_json_response(
                stream,
                "405 Method Not Allowed",
                &j_obj([
                    ("ok", JsonValue::Bool(false)),
                    ("error", JsonValue::Str("method not allowed".to_string())),
                ]),
            );
        }
        (_, path) if path.starts_with("/action/") => {
            write_json_response(
                stream,
                "405 Method Not Allowed",
                &j_obj([
                    ("ok", JsonValue::Bool(false)),
                    ("error", JsonValue::Str("method not allowed".to_string())),
                ]),
            );
        }
        _ => {
            write_json_response(
                stream,
                "404 Not Found",
                &j_obj([
                    ("ok", JsonValue::Bool(false)),
                    ("error", JsonValue::Str("route not found".to_string())),
                ]),
            );
        }
    }
}

#[cfg(feature = "mia-gui")]
fn serve_html_root(stream: &mut TcpStream, state: &MirrorRuntime) {
    let view_node = state.app.project_view_node();
    let html = render_view_document_html(&view_node, "Interlinked Live Web Mirror", "/events");
    write_http_response(
        stream,
        "200 OK",
        "text/html; charset=utf-8",
        html.as_bytes(),
    );
}

#[cfg(feature = "mia-gui")]
fn serve_view_json(stream: &mut TcpStream, state: &MirrorRuntime) {
    let view_node = state.app.project_view_node();
    let active_tab = mia_gui::app_runner::overlays::tool_tab_title(state.app.focused_space());
    let routes = state
        .router
        .route_paths()
        .into_iter()
        .map(|r| JsonValue::Str(r.to_string()))
        .collect();
    let recent_chat = state
        .sse_ring
        .recent_chat(MAX_SSE_RING_EVENTS)
        .into_iter()
        .map(|m| m.to_json())
        .collect();
    let body = j_obj([
        ("ok", JsonValue::Bool(true)),
        (
            "generation",
            JsonValue::Int(i64::try_from(state.generation).unwrap_or(i64::MAX)),
        ),
        (
            "latestEventId",
            JsonValue::Int(i64::try_from(state.sse_ring.latest_id()).unwrap_or(i64::MAX)),
        ),
        ("activeTab", JsonValue::Str(active_tab.to_string())),
        ("pmDirty", JsonValue::Bool(state.app.is_pm_dirty())),
        ("routes", JsonValue::Array(routes)),
        ("recentChat", JsonValue::Array(recent_chat)),
        ("view", view_node_to_json(&view_node)),
    ]);
    write_json_response(stream, "200 OK", &body);
}

#[cfg(feature = "mia-gui")]
fn serve_sse_events(stream: &mut TcpStream, state: &MirrorRuntime, req: &ParsedHttpRequest) {
    let last_event_id = req
        .headers
        .get("last-event-id")
        .and_then(|raw| raw.trim().parse::<u64>().ok());
    let events = state.sse_ring.events_since(last_event_id);
    let header = concat!(
        "HTTP/1.1 200 OK\r\n",
        "Content-Type: text/event-stream; charset=utf-8\r\n",
        "Cache-Control: no-cache\r\n",
        "Connection: close\r\n\r\n"
    );
    let _ = stream.write_all(header.as_bytes());
    for record in events {
        let _ = stream.write_all(record.format_wire().as_bytes());
    }
    let _ = stream.flush();
}

#[cfg(feature = "mia-gui")]
fn parse_chat_payload(body: &[u8]) -> Result<(String, String), String> {
    let raw = std::str::from_utf8(body).map_err(|_| "chat body must be valid UTF-8")?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty /chat body".to_string());
    }
    let val = parse_json(trimmed).map_err(|e| format!("invalid JSON body: {e}"))?;
    let sender = val
        .get("sender")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| "missing string 'sender' field".to_string())?;
    let text = val
        .get("text")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| "missing string 'text' field".to_string())?;
    Ok((sender.to_string(), text.to_string()))
}

#[cfg(feature = "mia-gui")]
fn serve_chat_post(stream: &mut TcpStream, state: &mut MirrorRuntime, req: &ParsedHttpRequest) {
    if let Err(reason) = validate_dispatch_headers(&req.headers) {
        write_json_response(
            stream,
            "403 Forbidden",
            &j_obj([
                ("ok", JsonValue::Bool(false)),
                ("error", JsonValue::Str(reason.to_string())),
            ]),
        );
        return;
    }

    let (sender, text) = match parse_chat_payload(&req.body) {
        Ok(pair) => pair,
        Err(msg) => {
            write_json_response(
                stream,
                "400 Bad Request",
                &j_obj([
                    ("ok", JsonValue::Bool(false)),
                    ("error", JsonValue::Str(msg)),
                ]),
            );
            return;
        }
    };

    match state.sse_ring.push_chat(&sender, &text, false) {
        Ok((_record, msg)) => {
            state.chat_messages = state.chat_messages.saturating_add(1);
            let resp = j_obj([
                ("ok", JsonValue::Bool(true)),
                (
                    "id",
                    JsonValue::Int(i64::try_from(msg.id).unwrap_or(i64::MAX)),
                ),
                ("sender", JsonValue::Str(msg.sender)),
                ("text", JsonValue::Str(msg.text)),
                ("is_local", JsonValue::Bool(msg.is_local)),
            ]);
            write_json_response(stream, "200 OK", &resp);
        }
        Err(err) => {
            write_json_response(
                stream,
                "400 Bad Request",
                &j_obj([
                    ("ok", JsonValue::Bool(false)),
                    ("error", JsonValue::Str(err.to_string())),
                ]),
            );
        }
    }
}

#[cfg(feature = "mia-gui")]
fn serve_collab_files_get(stream: &mut TcpStream, state: &MirrorRuntime) {
    let files: Vec<JsonValue> = state
        .sse_ring
        .recent_file_events(64)
        .into_iter()
        .map(|ev| ev.to_json())
        .collect();
    let resp = j_obj([
        ("ok", JsonValue::Bool(true)),
        ("count", j_usize(files.len())),
        ("files", JsonValue::Array(files)),
    ]);
    write_json_response(stream, "200 OK", &resp);
}

#[cfg(feature = "mia-gui")]
struct ParsedCollabFilePayload {
    transfer_id: u64,
    stage: String,
    filename: String,
    bytes: usize,
    chunk_index: u32,
    total_chunks: u32,
    blake3_hex: String,
    verified_root: bool,
}

#[cfg(feature = "mia-gui")]
fn parse_collab_file_payload(body: &[u8]) -> Result<ParsedCollabFilePayload, String> {
    let raw = std::str::from_utf8(body).map_err(|_| "collab file body must be valid UTF-8")?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty /collab/file body".to_string());
    }
    let val = parse_json(trimmed).map_err(|e| format!("invalid JSON body: {e}"))?;
    let transfer_id = val
        .get("transferId")
        .and_then(JsonValue::as_i64)
        .and_then(|n| u64::try_from(n).ok())
        .ok_or_else(|| "missing non-negative integer 'transferId'".to_string())?;
    let stage = val
        .get("stage")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| "missing string 'stage'".to_string())?
        .to_string();
    let filename = val
        .get("filename")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| "missing string 'filename'".to_string())?
        .to_string();
    let bytes = val
        .get("bytes")
        .and_then(JsonValue::as_i64)
        .and_then(|n| usize::try_from(n).ok())
        .ok_or_else(|| "missing non-negative integer 'bytes'".to_string())?;
    let chunk_index = val
        .get("chunkIndex")
        .and_then(JsonValue::as_i64)
        .and_then(|n| u32::try_from(n).ok())
        .unwrap_or(0);
    let total_chunks = val
        .get("totalChunks")
        .and_then(JsonValue::as_i64)
        .and_then(|n| u32::try_from(n).ok())
        .unwrap_or(0);
    let blake3_hex = val
        .get("blake3Hex")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let verified_root = val
        .get("verifiedRoot")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    Ok(ParsedCollabFilePayload {
        transfer_id,
        stage,
        filename,
        bytes,
        chunk_index,
        total_chunks,
        blake3_hex,
        verified_root,
    })
}

#[cfg(feature = "mia-gui")]
fn serve_collab_file_post(
    stream: &mut TcpStream,
    state: &mut MirrorRuntime,
    req: &ParsedHttpRequest,
) {
    if let Err(reason) = validate_dispatch_headers(&req.headers) {
        write_json_response(
            stream,
            "403 Forbidden",
            &j_obj([
                ("ok", JsonValue::Bool(false)),
                ("error", JsonValue::Str(reason.to_string())),
            ]),
        );
        return;
    }

    let p = match parse_collab_file_payload(&req.body) {
        Ok(p) => p,
        Err(msg) => {
            write_json_response(
                stream,
                "400 Bad Request",
                &j_obj([
                    ("ok", JsonValue::Bool(false)),
                    ("error", JsonValue::Str(msg)),
                ]),
            );
            return;
        }
    };

    match state.sse_ring.push_collab_file_event(
        p.transfer_id,
        &p.stage,
        &p.filename,
        p.bytes,
        p.chunk_index,
        p.total_chunks,
        &p.blake3_hex,
        p.verified_root,
    ) {
        Ok((_record, ev)) => {
            let resp = j_obj([("ok", JsonValue::Bool(true)), ("event", ev.to_json())]);
            write_json_response(stream, "200 OK", &resp);
        }
        Err(err) => {
            write_json_response(
                stream,
                "400 Bad Request",
                &j_obj([
                    ("ok", JsonValue::Bool(false)),
                    ("error", JsonValue::Str(err.to_string())),
                ]),
            );
        }
    }
}

#[cfg(feature = "mia-gui")]
fn validate_dispatch_headers(headers: &BTreeMap<String, String>) -> Result<(), &'static str> {
    let Some(host) = headers.get("host") else {
        return Err("missing Host header");
    };
    if !is_loopback_host_value(host) {
        return Err("non-loopback Host header rejected");
    }
    if let Some(origin) = headers.get("origin")
        && !is_loopback_origin_value(origin)
    {
        return Err("non-loopback Origin header rejected");
    }
    Ok(())
}

#[cfg(feature = "mia-gui")]
fn parse_dispatch_payload(
    body: &[u8],
    path_route: Option<&str>,
) -> Result<(String, JsonValue), String> {
    let raw = std::str::from_utf8(body).map_err(|_| "dispatch body must be valid UTF-8")?;
    let trimmed = raw.trim();

    if let Some(route_from_path) = path_route {
        let route = route_from_path.trim();
        if route.is_empty() {
            return Err("missing route in /action/<route>".to_string());
        }
        let payload = if trimmed.is_empty() {
            JsonValue::Null
        } else {
            parse_json(trimmed).map_err(|e| format!("invalid JSON payload: {e}"))?
        };
        return Ok((route.to_string(), payload));
    }

    if trimmed.is_empty() {
        return Err("empty /dispatch body".to_string());
    }
    if trimmed.starts_with('{') {
        return parse_dispatch_json_body(trimmed);
    }
    parse_dispatch_form_body(trimmed)
}

#[cfg(feature = "mia-gui")]
fn parse_dispatch_json_body(trimmed: &str) -> Result<(String, JsonValue), String> {
    let val = parse_json(trimmed).map_err(|e| format!("invalid JSON body: {e}"))?;
    let route = val
        .get("route")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "missing non-empty 'route' field".to_string())?
        .to_string();
    let payload = match val.get("payload") {
        None | Some(JsonValue::Null) => JsonValue::Null,
        Some(JsonValue::Str(s)) => {
            let s_trim = s.trim();
            if s_trim.starts_with('{') {
                parse_json(s_trim).unwrap_or_else(|_| JsonValue::Str(s.clone()))
            } else {
                JsonValue::Str(s.clone())
            }
        }
        Some(other) => other.clone(),
    };
    Ok((route, payload))
}

#[cfg(feature = "mia-gui")]
fn parse_dispatch_form_body(trimmed: &str) -> Result<(String, JsonValue), String> {
    let mut route: Option<String> = None;
    let mut payload_raw: Option<String> = None;
    for pair in trimmed.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        let key = percent_decode(k);
        let val = percent_decode(v);
        if key == "route" {
            route = Some(val);
        } else if key == "payload" {
            payload_raw = Some(val);
        }
    }
    let route = route
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "missing 'route' parameter in form body".to_string())?;
    let payload = match payload_raw {
        None => JsonValue::Null,
        Some(s) if s.trim().is_empty() => JsonValue::Null,
        Some(s) if s.trim().starts_with('{') => parse_json(s.trim()).unwrap_or(JsonValue::Str(s)),
        Some(s) => JsonValue::Str(s),
    };
    Ok((route, payload))
}

#[cfg(feature = "mia-gui")]
fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(feature = "mia-gui")]
const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(feature = "mia-gui")]
fn remote_web_mirror_principal() -> Principal {
    let peer_key_id = blake3_hash(b"interlinked-web-mirror-remote-peer");
    Principal::new(
        peer_key_id,
        2,
        InputOrigin::RemotePeer { peer_key_id },
        AgentGrantFlags::WRITE_FS,
    )
}

#[cfg(feature = "mia-gui")]
fn serve_dispatch_post(
    stream: &mut TcpStream,
    state: &mut MirrorRuntime,
    req: &ParsedHttpRequest,
    path_route: Option<&str>,
) {
    if let Err(reason) = validate_dispatch_headers(&req.headers) {
        write_json_response(
            stream,
            "403 Forbidden",
            &j_obj([
                ("ok", JsonValue::Bool(false)),
                ("error", JsonValue::Str(reason.to_string())),
            ]),
        );
        return;
    }

    let (route, payload) = match parse_dispatch_payload(&req.body, path_route) {
        Ok(pair) => pair,
        Err(msg) => {
            write_json_response(
                stream,
                "400 Bad Request",
                &j_obj([
                    ("ok", JsonValue::Bool(false)),
                    ("error", JsonValue::Str(msg)),
                ]),
            );
            return;
        }
    };

    let focus_epoch = state.router.current_focus_epoch();
    let outcome = state.router.dispatch(
        &mut state.app,
        RouteRequest {
            path: route.clone(),
            principal: remote_web_mirror_principal(),
            focus_epoch,
            payload,
        },
    );

    match outcome.status {
        RouteStatus::Ok => {
            state.dispatches_applied = state.dispatches_applied.saturating_add(1);
            state.generation = state.generation.saturating_add(1);
            let pm_saved = match persist_pm_if_dirty(&mut state.app, &state.pm_store_path) {
                Ok(true) => {
                    state.pm_auto_saves = state.pm_auto_saves.saturating_add(1);
                    true
                }
                Ok(false) | Err(_) => false,
            };
            let latest_view = state.app.project_view_node();
            let _ = state.sse_ring.push_view(&latest_view);
            let active_tab =
                mia_gui::app_runner::overlays::tool_tab_title(state.app.focused_space());
            let resp = j_obj([
                ("ok", JsonValue::Bool(true)),
                ("route", JsonValue::Str(route)),
                ("auditNote", JsonValue::Str(outcome.audit_note)),
                (
                    "generation",
                    JsonValue::Int(i64::try_from(state.generation).unwrap_or(i64::MAX)),
                ),
                ("activeTab", JsonValue::Str(active_tab.to_string())),
                ("pmSaved", JsonValue::Bool(pm_saved)),
                ("view", view_node_to_json(&outcome.view)),
            ]);
            write_json_response(stream, "200 OK", &resp);
        }
        RouteStatus::DeniedPolicy(reason) => {
            let resp = j_obj([
                ("ok", JsonValue::Bool(false)),
                ("status", JsonValue::Str("denied_policy".to_string())),
                ("route", JsonValue::Str(route)),
                ("error", JsonValue::Str(reason)),
                ("auditNote", JsonValue::Str(outcome.audit_note)),
            ]);
            write_json_response(stream, "403 Forbidden", &resp);
        }
        RouteStatus::RejectedKillSwitch => {
            let resp = j_obj([
                ("ok", JsonValue::Bool(false)),
                ("status", JsonValue::Str("rejected_kill_switch".to_string())),
                ("route", JsonValue::Str(route)),
                ("auditNote", JsonValue::Str(outcome.audit_note)),
            ]);
            write_json_response(stream, "403 Forbidden", &resp);
        }
        RouteStatus::NotFound(missing) => {
            let resp = j_obj([
                ("ok", JsonValue::Bool(false)),
                ("status", JsonValue::Str("not_found".to_string())),
                ("route", JsonValue::Str(missing)),
                ("auditNote", JsonValue::Str(outcome.audit_note)),
            ]);
            write_json_response(stream, "404 Not Found", &resp);
        }
    }
}

#[cfg(feature = "mia-gui")]
fn write_json_response(stream: &mut TcpStream, status: &str, payload: &JsonValue) {
    let body = payload.to_compact_string();
    write_http_response(
        stream,
        status,
        "application/json; charset=utf-8",
        body.as_bytes(),
    );
}

#[cfg(feature = "mia-gui")]
fn write_http_response(stream: &mut TcpStream, status: &str, content_type: &str, body: &[u8]) {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_bind_and_origin_validation_fail_closed() {
        assert!(parse_loopback_bind("127.0.0.1:0").is_ok());
        assert!(parse_loopback_bind("[::1]:0").is_ok());
        assert!(parse_loopback_bind("0.0.0.0:8080").is_err());
        assert!(parse_loopback_bind("[::]:8080").is_err());
        assert!(parse_loopback_bind("192.168.1.5:8080").is_err());

        assert!(is_loopback_host_value("127.0.0.1:8080"));
        assert!(is_loopback_host_value("localhost:3000"));
        assert!(is_loopback_host_value("[::1]:9000"));
        assert!(!is_loopback_host_value("evil.example:80"));
        assert!(!is_loopback_host_value("127.0.0.1.evil.example"));
        assert!(!is_loopback_host_value("127.0.0.1@evil.example"));

        assert!(is_loopback_origin_value("http://127.0.0.1:4567"));
        assert!(is_loopback_origin_value("http://localhost:4567"));
        assert!(is_loopback_origin_value("http://[::1]:4567"));
        assert!(!is_loopback_origin_value("https://evil.example"));
        assert!(!is_loopback_origin_value("http://localhost.evil.example"));
        assert!(!is_loopback_origin_value("http://127.0.0.1@evil.example"));
    }

    #[cfg(feature = "mia-gui")]
    mod live_tcp_tests {
        use std::fs;
        use std::path::PathBuf;
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::thread;

        use super::*;

        static MIRROR_SEQ: AtomicU64 = AtomicU64::new(0);

        struct TempDirGuard {
            path: PathBuf,
        }

        impl TempDirGuard {
            fn create(tag: &str) -> Result<Self, String> {
                let seq = MIRROR_SEQ.fetch_add(1, Ordering::Relaxed);
                let path = std::env::temp_dir().join(format!(
                    "interlinked-web-mirror-{tag}-{}-{seq}",
                    std::process::id()
                ));
                let _ = fs::remove_dir_all(&path);
                fs::create_dir_all(path.join("repo/src")).map_err(|e| e.to_string())?;
                fs::create_dir_all(path.join("home")).map_err(|e| e.to_string())?;
                fs::write(path.join("repo/src/lib.rs"), "pub fn ping() -> u32 { 1 }\n")
                    .map_err(|e| e.to_string())?;
                Ok(Self { path })
            }
        }

        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.path);
            }
        }

        fn send_raw_http(addr: SocketAddr, request: &str) -> Result<String, String> {
            let mut stream = TcpStream::connect(addr).map_err(|e| e.to_string())?;
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .map_err(|e| e.to_string())?;
            stream
                .write_all(request.as_bytes())
                .map_err(|e| e.to_string())?;
            let mut resp = String::new();
            stream
                .read_to_string(&mut resp)
                .map_err(|e| e.to_string())?;
            Ok(resp)
        }

        fn assert_mirror_read_endpoints(addr: SocketAddr) -> Result<(), String> {
            // 1. GET / returns HTML5 with EventSource and data-il-route attributes.
            let html_resp = send_raw_http(
                addr,
                &format!("GET / HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
            )?;
            assert!(html_resp.starts_with("HTTP/1.1 200 OK\r\n"));
            assert!(html_resp.contains("Content-Type: text/html; charset=utf-8"));
            assert!(html_resp.contains("EventSource"));
            assert!(html_resp.contains("data-il-route=\"tab/studio\""));

            // 2. GET /events returns SSE event: view snapshot with id: 1 and closes cleanly.
            let sse_resp = send_raw_http(
                addr,
                &format!("GET /events HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
            )?;
            assert!(sse_resp.starts_with("HTTP/1.1 200 OK\r\n"));
            assert!(sse_resp.contains("text/event-stream"));
            assert!(sse_resp.contains("id: 1\n"));
            assert!(sse_resp.contains("event: view\n"));

            // 3. GET /view.json returns JSON snapshot with latestEventId and recentChat.
            let view_resp = send_raw_http(
                addr,
                &format!("GET /view.json HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
            )?;
            assert!(view_resp.starts_with("HTTP/1.1 200 OK\r\n"));
            assert!(view_resp.contains("\"activeTab\":\"1: Code\""));
            assert!(view_resp.contains("\"latestEventId\":1"));
            assert!(view_resp.contains("\"recentChat\":[]"));
            Ok(())
        }

        fn send_chat_post(addr: SocketAddr, origin: &str, body: &str) -> Result<String, String> {
            send_raw_http(
                addr,
                &format!(
                    "POST /chat HTTP/1.1\r\nHost: {addr}\r\nOrigin: {origin}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                ),
            )
        }

        fn assert_mirror_chat_and_sse_replay(addr: SocketAddr) -> Result<(), String> {
            let local_origin = format!("http://{addr}");

            // 9. POST /chat with external Origin -> 403 Forbidden.
            let evil_chat = send_chat_post(
                addr,
                "https://evil.example",
                r#"{"sender":"attacker","text":"nope"}"#,
            )?;
            assert!(evil_chat.starts_with("HTTP/1.1 403 Forbidden\r\n"));

            // 10. POST /chat with loopback Origin -> 200 OK JSON with assigned id.
            let chat_resp = send_chat_post(
                addr,
                &local_origin,
                r#"{"sender":"remote-peer","text":"hello from mirror"}"#,
            )?;
            assert!(chat_resp.starts_with("HTTP/1.1 200 OK\r\n"));
            let (_, body_raw) = chat_resp
                .split_once("\r\n\r\n")
                .ok_or("missing HTTP body separator on /chat")?;
            let chat_json = parse_json(body_raw).map_err(|e| e.to_string())?;
            assert_eq!(chat_json.get("ok").and_then(JsonValue::as_bool), Some(true));
            let chat_id = chat_json
                .get("id")
                .and_then(JsonValue::as_i64)
                .ok_or("missing chat id")?;
            assert_eq!(chat_id, 4);
            assert_eq!(
                chat_json.get("sender").and_then(JsonValue::as_str),
                Some("remote-peer")
            );
            assert_eq!(
                chat_json.get("is_local").and_then(JsonValue::as_bool),
                Some(false)
            );

            // 11. GET /events with Last-Event-ID: 2 returns ONLY events 3 (view) and 4 (chat).
            let replay_resp = send_raw_http(
                addr,
                &format!(
                    "GET /events HTTP/1.1\r\nHost: {addr}\r\nLast-Event-ID: 2\r\nConnection: close\r\n\r\n"
                ),
            )?;
            assert!(replay_resp.starts_with("HTTP/1.1 200 OK\r\n"));
            assert!(!replay_resp.contains("id: 1\n"));
            assert!(!replay_resp.contains("id: 2\n"));
            assert!(replay_resp.contains("id: 3\nevent: view\n"));
            assert!(replay_resp.contains("id: 4\nevent: chat\n"));
            assert!(replay_resp.contains("hello from mirror"));

            // 12. GET /view.json reflects latestEventId=4 and recentChat entry.
            let view_after = send_raw_http(
                addr,
                &format!("GET /view.json HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
            )?;
            assert!(view_after.starts_with("HTTP/1.1 200 OK\r\n"));
            assert!(view_after.contains("\"latestEventId\":4"));
            assert!(view_after.contains("\"sender\":\"remote-peer\""));
            Ok(())
        }

        fn assert_mirror_collab_file_endpoints(addr: SocketAddr) -> Result<(), String> {
            let local_origin = format!("http://{addr}");
            let body = r#"{"transferId":7,"stage":"completed","filename":"patch.bin","bytes":512,"chunkIndex":2,"totalChunks":2,"blake3Hex":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","verifiedRoot":true}"#;
            let evil_file = send_raw_http(
                addr,
                &format!(
                    "POST /collab/file HTTP/1.1\r\nHost: {addr}\r\nOrigin: https://evil.example\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                ),
            )?;
            assert!(evil_file.starts_with("HTTP/1.1 403 Forbidden\r\n"));

            let ok_file = send_raw_http(
                addr,
                &format!(
                    "POST /collab/file HTTP/1.1\r\nHost: {addr}\r\nOrigin: {local_origin}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                ),
            )?;
            assert!(ok_file.starts_with("HTTP/1.1 200 OK\r\n"));
            assert!(ok_file.contains("\"stage\":\"completed\""));
            assert!(ok_file.contains("\"verified_root\":true"));

            let list_resp = send_raw_http(
                addr,
                &format!("GET /collab/files HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
            )?;
            assert!(list_resp.starts_with("HTTP/1.1 200 OK\r\n"));
            assert!(list_resp.contains("\"count\":1"));
            assert!(list_resp.contains("\"filename\":\"patch.bin\""));

            let sse_file = send_raw_http(
                addr,
                &format!(
                    "GET /events HTTP/1.1\r\nHost: {addr}\r\nLast-Event-ID: 4\r\nConnection: close\r\n\r\n"
                ),
            )?;
            assert!(sse_file.starts_with("HTTP/1.1 200 OK\r\n"));
            assert!(sse_file.contains("event: collab_file\n"));
            assert!(sse_file.contains("\"patch.bin\""));
            Ok(())
        }

        fn send_dispatch_post(
            addr: SocketAddr,
            origin: &str,
            body: &str,
        ) -> Result<String, String> {
            send_raw_http(
                addr,
                &format!(
                    "POST /dispatch HTTP/1.1\r\nHost: {addr}\r\nOrigin: {origin}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                ),
            )
        }

        fn assert_mirror_dispatch_endpoints(addr: SocketAddr, repo: &Path) -> Result<(), String> {
            let local_origin = format!("http://{addr}");

            // 4. POST /dispatch with external Origin -> 403 Forbidden.
            let evil_resp = send_dispatch_post(
                addr,
                "https://evil.example",
                r#"{"route":"tab/studio","payload":{}}"#,
            )?;
            assert!(evil_resp.starts_with("HTTP/1.1 403 Forbidden\r\n"));

            // 5. POST /dispatch exceeding 16 KiB -> 413 Payload Too Large.
            let huge_resp = send_raw_http(
                addr,
                &format!(
                    "POST /dispatch HTTP/1.1\r\nHost: {addr}\r\nOrigin: {local_origin}\r\nContent-Length: 20000\r\nConnection: close\r\n\r\n"
                ),
            )?;
            assert!(huge_resp.starts_with("HTTP/1.1 413 Payload Too Large\r\n"));

            // 6. POST /dispatch on allowed remote route `tab/studio` succeeds.
            let tab_resp = send_dispatch_post(
                addr,
                &local_origin,
                r#"{"route":"tab/studio","payload":{}}"#,
            )?;
            assert!(tab_resp.starts_with("HTTP/1.1 200 OK\r\n"));
            assert!(tab_resp.contains("\"activeTab\":\"6: Studio\""));

            // 7. POST /dispatch on `command/capture_idea` mutates PM and auto-saves off-root pm.json.
            let idea_resp = send_dispatch_post(
                addr,
                &local_origin,
                r#"{"route":"command/capture_idea","payload":{"title":"Mirror Idea","summary":"Saved via web-mirror"}}"#,
            )?;
            assert!(idea_resp.starts_with("HTTP/1.1 200 OK\r\n"));
            assert!(idea_resp.contains("\"pmSaved\":true"));
            assert!(!repo.join(".agents").exists());

            // 8. POST /dispatch on hardware-local route `vcs/commit_staged` is denied fail-closed.
            let commit_resp = send_dispatch_post(
                addr,
                &local_origin,
                r#"{"route":"vcs/commit_staged","payload":{"message":"should fail"}}"#,
            )?;
            assert!(commit_resp.starts_with("HTTP/1.1 403 Forbidden\r\n"));
            assert!(commit_resp.contains("\"status\":\"denied_policy\""));
            Ok(())
        }

        #[test]
        fn web_mirror_serves_html_sse_enforces_origin_pm_autosave_and_denies_hardware_local()
        -> Result<(), String> {
            let guard = TempDirGuard::create("live")?;
            let repo = guard.path.join("repo");
            let home = guard.path.join("home");
            let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
            let addr = listener.local_addr().map_err(|e| e.to_string())?;

            let cli_args = WebMirrorCliArgs {
                target: Some(repo.to_string_lossy().to_string()),
                off_root: true,
                bind: addr.to_string(),
                tab: GuiTabChoice::Code,
                max_requests: Some(16),
                as_json: true,
            };
            let repo_bg = repo.clone();
            let home_bg = home.clone();
            let server = thread::spawn(move || {
                serve_web_mirror_listener(listener, &repo_bg, &cli_args, Some(&home_bg))
            });

            assert_mirror_read_endpoints(addr)?;
            assert_mirror_dispatch_endpoints(addr, &repo)?;
            assert_mirror_chat_and_sse_replay(addr)?;
            assert_mirror_collab_file_endpoints(addr)?;

            let summary = server
                .join()
                .map_err(|_| "web-mirror server thread panicked".to_string())??;
            assert_eq!(summary.requests_served, 16);
            assert_eq!(summary.dispatches_applied, 2);
            assert_eq!(summary.pm_auto_saves, 1);
            assert_eq!(summary.chat_messages, 1);
            assert_eq!(summary.active_tab, "6: Studio");
            assert!(summary.off_root);

            let pm_path =
                crate::commands::gui_view::resolve_gui_pm_store_path(&repo, true, Some(&home));
            assert!(pm_path.is_file());
            let pm_text = fs::read_to_string(&pm_path).map_err(|e| e.to_string())?;
            assert!(pm_text.contains("Mirror Idea"));
            Ok(())
        }
    }
}
