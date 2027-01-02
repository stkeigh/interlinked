//! Capability lockfile codec, escalation diffing, and fail-closed install verification
//! for Ring-1 Sans-I/O extension packages.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::manifest::{ExtensionError, PackageId};
use crate::store::{HOLD_WINDOW_SECS, RevocationList, TufCatalogEntry, is_hold_elapsed};

/// Canonical schema version for the deterministic extension capability lockfile codec.
pub const LOCKFILE_SCHEMA_VERSION: u32 = 1;

const LOCKFILE_HEADER_PREFIX: &str = "interlinked-ext-lock-v1 schema=";
const LOCKFILE_FIELD_COUNT: usize = 6;
const BLAKE3_HEX_LEN: usize = 64;

/// Explicit runtime capability granted to an extension package.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ExtensionCapability {
    ThemeOnly,
    ReadWorkspace,
    WriteWorkspace,
    LoopbackNetwork,
    McpReadOnlyTool,
    McpMutatingTool,
}

impl ExtensionCapability {
    /// Returns the canonical lowercase snake_case capability token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ThemeOnly => "theme_only",
            Self::ReadWorkspace => "read_workspace",
            Self::WriteWorkspace => "write_workspace",
            Self::LoopbackNetwork => "loopback_network",
            Self::McpReadOnlyTool => "mcp_read_only_tool",
            Self::McpMutatingTool => "mcp_mutating_tool",
        }
    }

    /// Parses a canonical lowercase snake_case capability token.
    pub fn parse_str(raw: &str) -> Result<Self, ExtensionError> {
        match raw {
            "theme_only" => Ok(Self::ThemeOnly),
            "read_workspace" => Ok(Self::ReadWorkspace),
            "write_workspace" => Ok(Self::WriteWorkspace),
            "loopback_network" => Ok(Self::LoopbackNetwork),
            "mcp_read_only_tool" => Ok(Self::McpReadOnlyTool),
            "mcp_mutating_tool" => Ok(Self::McpMutatingTool),
            _ => Err(ExtensionError::InvalidManifest(format!(
                "unknown extension capability '{raw}'"
            ))),
        }
    }
}

impl fmt::Display for ExtensionCapability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Fail-closed policy governing extension installation capabilities and hold window checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityPolicy {
    pub allowed: BTreeSet<ExtensionCapability>,
    pub require_hold_window: bool,
}

impl Default for CapabilityPolicy {
    fn default() -> Self {
        let mut allowed = BTreeSet::new();
        allowed.insert(ExtensionCapability::ThemeOnly);
        allowed.insert(ExtensionCapability::ReadWorkspace);
        allowed.insert(ExtensionCapability::McpReadOnlyTool);
        Self {
            allowed,
            require_hold_window: true,
        }
    }
}

/// Single locked extension record binding identity, BLAKE3 digest, capabilities, and publish time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionLockEntry {
    pub package_id: String,
    pub repo_id: u64,
    pub version: String,
    pub blake3_hex: String,
    pub capabilities: BTreeSet<ExtensionCapability>,
    pub published_at_secs: u64,
}

/// Deterministic lockfile mapping package IDs to locked extension entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionLockfile {
    pub schema_version: u32,
    pub entries: BTreeMap<String, ExtensionLockEntry>,
}

impl Default for ExtensionLockfile {
    fn default() -> Self {
        Self {
            schema_version: LOCKFILE_SCHEMA_VERSION,
            entries: BTreeMap::new(),
        }
    }
}

/// Result of comparing capabilities between an existing and candidate lock entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EscalationReport {
    pub added_capabilities: Vec<ExtensionCapability>,
    pub requires_operator_approval: bool,
}

/// Computes newly added capabilities in deterministic order and flags operator approval
/// whenever an upgrade escalates privileges.
#[must_use]
pub fn diff_capability_escalation(
    old: &ExtensionLockEntry,
    new: &ExtensionLockEntry,
) -> EscalationReport {
    let added_capabilities: Vec<ExtensionCapability> = new
        .capabilities
        .difference(&old.capabilities)
        .copied()
        .collect();
    let requires_operator_approval = !added_capabilities.is_empty();
    EscalationReport {
        added_capabilities,
        requires_operator_approval,
    }
}

/// Verifies that a lock entry is safe to install under `policy` and `revocations` at `now_secs`.
pub fn verify_lock_entry_install(
    entry: &ExtensionLockEntry,
    policy: &CapabilityPolicy,
    revocations: &RevocationList,
    now_secs: u64,
) -> Result<(), ExtensionError> {
    PackageId::parse(&entry.package_id, entry.repo_id)?;
    validate_lock_version(&entry.version)?;
    let digest = parse_blake3_hex(&entry.blake3_hex)?;
    revocations.ensure_not_revoked(&digest)?;

    if policy.require_hold_window {
        enforce_hold_window(entry, digest, now_secs)?;
    }
    enforce_capability_policy(&entry.capabilities, &policy.allowed)
}

/// Encodes an [`ExtensionLockfile`] into a canonical, deterministic, LF-normalized line format.
pub fn encode_lockfile_lines(lock: &ExtensionLockfile) -> Result<String, ExtensionError> {
    validate_schema_version(lock.schema_version)?;
    let mut out = format!("{LOCKFILE_HEADER_PREFIX}{}\n", lock.schema_version);
    for (key, entry) in &lock.entries {
        if key != &entry.package_id {
            return Err(ExtensionError::InvalidManifest(format!(
                "lockfile key '{key}' does not match entry package_id '{}'",
                entry.package_id
            )));
        }
        validate_lock_entry_fields(entry)?;
        let caps = encode_capabilities(&entry.capabilities);
        out.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\t{}\n",
            entry.package_id,
            entry.repo_id,
            entry.version,
            entry.blake3_hex,
            entry.published_at_secs,
            caps
        ));
    }
    Ok(out)
}

/// Parses a canonical LF-normalized lockfile, rejecting control characters, malformed lines,
/// duplicate package keys, invalid capabilities, and bad BLAKE3 hex digests.
pub fn parse_lockfile_lines(raw: &str) -> Result<ExtensionLockfile, ExtensionError> {
    reject_disallowed_control_chars(raw)?;
    let body = raw.strip_suffix('\n').unwrap_or(raw);
    if body.is_empty() {
        return Err(ExtensionError::InvalidManifest(
            "lockfile is empty".to_owned(),
        ));
    }
    let mut lines = body.split('\n');
    let Some(header) = lines.next() else {
        return Err(ExtensionError::InvalidManifest(
            "lockfile missing header line".to_owned(),
        ));
    };
    let schema_version = parse_header_schema(header)?;
    let mut entries = BTreeMap::new();
    for (offset, line) in lines.enumerate() {
        let line_no = offset + 2;
        let entry = parse_entry_line(line, line_no)?;
        if entries.contains_key(&entry.package_id) {
            return Err(ExtensionError::InvalidManifest(format!(
                "duplicate package_id '{}' at line {line_no}",
                entry.package_id
            )));
        }
        entries.insert(entry.package_id.clone(), entry);
    }
    Ok(ExtensionLockfile {
        schema_version,
        entries,
    })
}

fn enforce_hold_window(
    entry: &ExtensionLockEntry,
    digest: [u8; 32],
    now_secs: u64,
) -> Result<(), ExtensionError> {
    let catalog_entry = TufCatalogEntry {
        package_id: entry.package_id.clone(),
        version: entry.version.clone(),
        sha256: digest,
        published_unix: entry.published_at_secs,
    };
    if !is_hold_elapsed(&catalog_entry, now_secs) {
        let elapsed = now_secs.saturating_sub(entry.published_at_secs);
        let remaining_secs = HOLD_WINDOW_SECS.saturating_sub(elapsed);
        return Err(ExtensionError::HoldWindowNotElapsed {
            package_id: entry.package_id.clone(),
            remaining_secs,
        });
    }
    Ok(())
}

fn enforce_capability_policy(
    requested: &BTreeSet<ExtensionCapability>,
    allowed: &BTreeSet<ExtensionCapability>,
) -> Result<(), ExtensionError> {
    for cap in requested {
        if !allowed.contains(cap) {
            return Err(ExtensionError::InvalidManifest(format!(
                "capability '{}' is denied by policy",
                cap.as_str()
            )));
        }
    }
    Ok(())
}

fn validate_schema_version(schema_version: u32) -> Result<(), ExtensionError> {
    if schema_version != LOCKFILE_SCHEMA_VERSION {
        return Err(ExtensionError::InvalidManifest(format!(
            "unsupported lockfile schema version {schema_version}"
        )));
    }
    Ok(())
}

fn validate_lock_entry_fields(entry: &ExtensionLockEntry) -> Result<(), ExtensionError> {
    PackageId::parse(&entry.package_id, entry.repo_id)?;
    validate_lock_version(&entry.version)?;
    let _digest = parse_blake3_hex(&entry.blake3_hex)?;
    Ok(())
}

fn validate_lock_version(version: &str) -> Result<(), ExtensionError> {
    if version.is_empty() || version.len() > 64 {
        return Err(ExtensionError::InvalidManifest(
            "lock entry version length must be 1..=64".to_owned(),
        ));
    }
    let valid = version
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'));
    if !valid {
        return Err(ExtensionError::InvalidManifest(
            "lock entry version contains invalid characters".to_owned(),
        ));
    }
    Ok(())
}

fn decode_lower_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn parse_blake3_hex(hex: &str) -> Result<[u8; 32], ExtensionError> {
    let bytes = hex.as_bytes();
    if bytes.len() != BLAKE3_HEX_LEN {
        return Err(ExtensionError::InvalidManifest(
            "blake3_hex must be exactly 64 lowercase hex characters".to_owned(),
        ));
    }
    let mut digest = [0u8; 32];
    for (idx, chunk) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let Some(hi) = decode_lower_hex_nibble(chunk[0]) else {
            return Err(ExtensionError::InvalidManifest(
                "blake3_hex must contain only lowercase ASCII hex characters".to_owned(),
            ));
        };
        let Some(lo) = decode_lower_hex_nibble(chunk[1]) else {
            return Err(ExtensionError::InvalidManifest(
                "blake3_hex must contain only lowercase ASCII hex characters".to_owned(),
            ));
        };
        digest[idx] = (hi << 4) | lo;
    }
    Ok(digest)
}

fn reject_disallowed_control_chars(raw: &str) -> Result<(), ExtensionError> {
    for ch in raw.chars() {
        if ch.is_control() && ch != '\n' && ch != '\t' {
            return Err(ExtensionError::InvalidManifest(format!(
                "lockfile contains disallowed control character U+{:04X}",
                u32::from(ch)
            )));
        }
    }
    Ok(())
}

fn parse_header_schema(header: &str) -> Result<u32, ExtensionError> {
    let Some(version_str) = header.strip_prefix(LOCKFILE_HEADER_PREFIX) else {
        return Err(ExtensionError::InvalidManifest(
            "lockfile header must start with 'interlinked-ext-lock-v1 schema='".to_owned(),
        ));
    };
    let schema_version: u32 = version_str.parse().map_err(|_| {
        ExtensionError::InvalidManifest(format!("invalid lockfile schema version '{version_str}'"))
    })?;
    validate_schema_version(schema_version)?;
    Ok(schema_version)
}

fn parse_entry_line(line: &str, line_no: usize) -> Result<ExtensionLockEntry, ExtensionError> {
    let fields: Vec<&str> = line.split('\t').collect();
    if fields.len() != LOCKFILE_FIELD_COUNT {
        return Err(ExtensionError::InvalidManifest(format!(
            "malformed lockfile entry at line {line_no}: expected {LOCKFILE_FIELD_COUNT} fields, got {}",
            fields.len()
        )));
    }
    let package_id = fields[0];
    let repo_id: u64 = fields[1].parse().map_err(|_| {
        ExtensionError::InvalidManifest(format!(
            "invalid repo_id '{}' at line {line_no}",
            fields[1]
        ))
    })?;
    PackageId::parse(package_id, repo_id)?;
    validate_lock_version(fields[2])?;
    let _digest = parse_blake3_hex(fields[3])?;
    let published_at_secs: u64 = fields[4].parse().map_err(|_| {
        ExtensionError::InvalidManifest(format!(
            "invalid published_at_secs '{}' at line {line_no}",
            fields[4]
        ))
    })?;
    let capabilities = parse_capabilities(fields[5], line_no)?;
    Ok(ExtensionLockEntry {
        package_id: package_id.to_owned(),
        repo_id,
        version: fields[2].to_owned(),
        blake3_hex: fields[3].to_owned(),
        capabilities,
        published_at_secs,
    })
}

fn encode_capabilities(capabilities: &BTreeSet<ExtensionCapability>) -> String {
    let mut out = String::new();
    for (idx, cap) in capabilities.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(cap.as_str());
    }
    out
}

fn parse_capabilities(
    raw: &str,
    line_no: usize,
) -> Result<BTreeSet<ExtensionCapability>, ExtensionError> {
    let mut caps = BTreeSet::new();
    if raw.is_empty() {
        return Ok(caps);
    }
    for token in raw.split(',') {
        let cap = ExtensionCapability::parse_str(token)?;
        if !caps.insert(cap) {
            return Err(ExtensionError::InvalidManifest(format!(
                "duplicate capability '{token}' at line {line_no}"
            )));
        }
    }
    Ok(caps)
}
