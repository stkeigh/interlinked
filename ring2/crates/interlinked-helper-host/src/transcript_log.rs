//! Bounded FIFO transcript log and deterministic replay verification for
//! Ring-2 helper host IPC exchanges.

use std::collections::{BTreeMap, VecDeque};

use interlinked_core::json::JsonValue;

use crate::protocol::{HelperError, HelperKind, decode_hex_32, encode_hex_32};

/// Maximum number of helper exchanges retained in a [`HelperTranscriptLog`].
pub const MAX_TRANSCRIPT_ENTRIES: usize = 256;

/// Single recorded request/response exchange with BLAKE3 integrity digests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperTranscriptEntry {
    pub seq: u64,
    pub kind: HelperKind,
    pub request_blake3_hex: String,
    pub response_blake3_hex: String,
    pub duration_us: u64,
    pub ok: bool,
}

/// Outcome of comparing two [`HelperTranscriptLog`] histories for replay parity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TranscriptReplayVerdict {
    pub matched: bool,
    pub checked_entries: usize,
    pub first_mismatch_seq: Option<u64>,
}

/// Bounded FIFO log of helper exchanges supporting latency quantiles and
/// deterministic replay drift detection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperTranscriptLog {
    entries: VecDeque<HelperTranscriptEntry>,
}

impl Default for HelperTranscriptLog {
    fn default() -> Self {
        Self::new()
    }
}

impl HelperTranscriptLog {
    /// Creates an empty [`HelperTranscriptLog`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: VecDeque::with_capacity(MAX_TRANSCRIPT_ENTRIES),
        }
    }

    /// Validates both BLAKE3 hex digests (64 ASCII hex chars), normalizes them
    /// to lowercase, and appends the entry while evicting the oldest entry if
    /// the log exceeds [`MAX_TRANSCRIPT_ENTRIES`].
    pub fn record_exchange(&mut self, mut entry: HelperTranscriptEntry) -> Result<(), HelperError> {
        entry.request_blake3_hex = normalize_blake3_hex(&entry.request_blake3_hex)?;
        entry.response_blake3_hex = normalize_blake3_hex(&entry.response_blake3_hex)?;

        if self.entries.len() == MAX_TRANSCRIPT_ENTRIES {
            let _ = self.entries.pop_front();
        }
        self.entries.push_back(entry);
        Ok(())
    }

    /// Returns a cloned snapshot of all retained entries in FIFO order.
    #[must_use]
    pub fn entries(&self) -> Vec<HelperTranscriptEntry> {
        self.entries.iter().cloned().collect()
    }

    /// Computes the nearest-rank 95th percentile `duration_us` across retained
    /// entries, returning `0` when the log is empty.
    #[must_use]
    pub fn p95_duration_us(&self) -> u64 {
        if self.entries.is_empty() {
            return 0;
        }
        let mut durations: Vec<u64> = self.entries.iter().map(|e| e.duration_us).collect();
        durations.sort_unstable();
        let len = durations.len();
        let rank = len.saturating_mul(95).div_ceil(100);
        let idx = rank.saturating_sub(1).min(len - 1);
        durations[idx]
    }

    /// Deterministically compares `seq`, `kind`, request/response BLAKE3
    /// digests, and `ok` flags against `other`, ignoring timing jitter.
    #[must_use]
    pub fn verify_replay_against(&self, other: &Self) -> TranscriptReplayVerdict {
        let min_len = self.entries.len().min(other.entries.len());
        for idx in 0..min_len {
            let lhs = &self.entries[idx];
            let rhs = &other.entries[idx];
            if entries_differ(lhs, rhs) {
                return TranscriptReplayVerdict {
                    matched: false,
                    checked_entries: idx + 1,
                    first_mismatch_seq: Some(lhs.seq),
                };
            }
        }

        if self.entries.len() != other.entries.len() {
            let mismatch_seq = self
                .entries
                .get(min_len)
                .or_else(|| other.entries.get(min_len))
                .map(|entry| entry.seq);
            return TranscriptReplayVerdict {
                matched: false,
                checked_entries: min_len,
                first_mismatch_seq: mismatch_seq,
            };
        }

        TranscriptReplayVerdict {
            matched: true,
            checked_entries: min_len,
            first_mismatch_seq: None,
        }
    }

    /// Serializes this transcript log into a deterministic [`JsonValue`].
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut root = BTreeMap::new();
        root.insert(
            "max_entries".to_string(),
            JsonValue::Int(usize_to_i64(MAX_TRANSCRIPT_ENTRIES)),
        );
        root.insert(
            "entry_count".to_string(),
            JsonValue::Int(usize_to_i64(self.entries.len())),
        );
        root.insert(
            "p95_duration_us".to_string(),
            JsonValue::Int(u64_to_i64(self.p95_duration_us())),
        );
        let items: Vec<JsonValue> = self.entries.iter().map(entry_to_json).collect();
        root.insert("entries".to_string(), JsonValue::Array(items));
        JsonValue::Object(root)
    }
}

fn normalize_blake3_hex(hex: &str) -> Result<String, HelperError> {
    let digest = decode_hex_32(hex)?;
    Ok(encode_hex_32(&digest))
}

fn entries_differ(lhs: &HelperTranscriptEntry, rhs: &HelperTranscriptEntry) -> bool {
    lhs.seq != rhs.seq
        || lhs.kind != rhs.kind
        || lhs.request_blake3_hex != rhs.request_blake3_hex
        || lhs.response_blake3_hex != rhs.response_blake3_hex
        || lhs.ok != rhs.ok
}

fn entry_to_json(entry: &HelperTranscriptEntry) -> JsonValue {
    let mut obj = BTreeMap::new();
    obj.insert("seq".to_string(), JsonValue::Int(u64_to_i64(entry.seq)));
    obj.insert(
        "kind".to_string(),
        JsonValue::Str(entry.kind.as_str().to_string()),
    );
    obj.insert(
        "request_blake3_hex".to_string(),
        JsonValue::Str(entry.request_blake3_hex.clone()),
    );
    obj.insert(
        "response_blake3_hex".to_string(),
        JsonValue::Str(entry.response_blake3_hex.clone()),
    );
    obj.insert(
        "duration_us".to_string(),
        JsonValue::Int(u64_to_i64(entry.duration_us)),
    );
    obj.insert("ok".to_string(), JsonValue::Bool(entry.ok));
    JsonValue::Object(obj)
}

fn u64_to_i64(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn usize_to_i64(value: usize) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use interlinked_crypto::blake3_hash;

    use super::*;

    fn hex_digest(label: &[u8]) -> String {
        encode_hex_32(&blake3_hash(label))
    }

    fn sample_entry(seq: u64, duration_us: u64, ok: bool) -> HelperTranscriptEntry {
        let req_label = format!("req-{seq}");
        let resp_label = format!("resp-{seq}");
        HelperTranscriptEntry {
            seq,
            kind: HelperKind::AudioSymphoniaMpl2,
            request_blake3_hex: hex_digest(req_label.as_bytes()),
            response_blake3_hex: hex_digest(resp_label.as_bytes()),
            duration_us,
            ok,
        }
    }

    #[test]
    fn bounded_fifo_evicts_oldest_entries_beyond_max() -> Result<(), HelperError> {
        let mut log = HelperTranscriptLog::new();
        let total = MAX_TRANSCRIPT_ENTRIES + 5;
        for seq in 0..total {
            log.record_exchange(sample_entry(seq as u64, seq as u64 * 10, true))?;
        }

        let entries = log.entries();
        assert_eq!(entries.len(), MAX_TRANSCRIPT_ENTRIES);
        assert_eq!(entries.first().map(|e| e.seq), Some(5));
        assert_eq!(entries.last().map(|e| e.seq), Some((total - 1) as u64));
        Ok(())
    }

    #[test]
    fn normalizes_uppercase_hex_and_rejects_invalid_digests() -> Result<(), HelperError> {
        let mut log = HelperTranscriptLog::default();
        let req_lower = hex_digest(b"upper-req");
        let resp_lower = hex_digest(b"upper-resp");

        log.record_exchange(HelperTranscriptEntry {
            seq: 1,
            kind: HelperKind::DwgAcadrustMpl2,
            request_blake3_hex: req_lower.to_ascii_uppercase(),
            response_blake3_hex: resp_lower.to_ascii_uppercase(),
            duration_us: 250,
            ok: true,
        })?;

        let stored = log.entries();
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].request_blake3_hex, req_lower);
        assert_eq!(stored[0].response_blake3_hex, resp_lower);

        let invalid_cases = [
            ("deadbeef".to_string(), resp_lower.clone()),
            (req_lower.clone(), "deadbeef".to_string()),
            ("g".repeat(64), resp_lower),
            (req_lower, "0".repeat(65)),
        ];
        for (req_hex, resp_hex) in invalid_cases {
            let res = log.record_exchange(HelperTranscriptEntry {
                seq: 2,
                kind: HelperKind::CodecHwFfmpeg,
                request_blake3_hex: req_hex,
                response_blake3_hex: resp_hex,
                duration_us: 100,
                ok: false,
            });
            assert!(matches!(res, Err(HelperError::InvalidHexDigest(_))));
        }
        assert_eq!(log.entries().len(), 1);
        Ok(())
    }

    #[test]
    fn computes_nearest_rank_p95_duration_us() -> Result<(), HelperError> {
        let mut log = HelperTranscriptLog::new();
        assert_eq!(log.p95_duration_us(), 0);

        log.record_exchange(sample_entry(1, 42, true))?;
        assert_eq!(log.p95_duration_us(), 42);

        let mut twenty = HelperTranscriptLog::new();
        for seq in (1u64..=20).rev() {
            twenty.record_exchange(sample_entry(seq, seq * 100, true))?;
        }
        assert_eq!(twenty.p95_duration_us(), 1900);

        let mut nineteen = HelperTranscriptLog::new();
        for seq in 1u64..=19 {
            nineteen.record_exchange(sample_entry(seq, seq * 10, true))?;
        }
        assert_eq!(nineteen.p95_duration_us(), 190);

        let mut hundred = HelperTranscriptLog::new();
        for seq in 1u64..=100 {
            hundred.record_exchange(sample_entry(seq, seq, true))?;
        }
        assert_eq!(hundred.p95_duration_us(), 95);
        Ok(())
    }

    #[test]
    fn replay_matches_ignoring_duration_jitter() -> Result<(), HelperError> {
        let empty = HelperTranscriptLog::new();
        assert_eq!(
            empty.verify_replay_against(&HelperTranscriptLog::default()),
            TranscriptReplayVerdict {
                matched: true,
                checked_entries: 0,
                first_mismatch_seq: None,
            }
        );

        let mut baseline = HelperTranscriptLog::new();
        let mut replayed = HelperTranscriptLog::new();
        for seq in 1u64..=3 {
            baseline.record_exchange(sample_entry(seq, seq * 100, true))?;
            replayed.record_exchange(sample_entry(seq, seq * 999, true))?;
        }

        assert_eq!(
            baseline.verify_replay_against(&replayed),
            TranscriptReplayVerdict {
                matched: true,
                checked_entries: 3,
                first_mismatch_seq: None,
            }
        );
        Ok(())
    }

    #[test]
    fn replay_detects_digest_and_length_drift() -> Result<(), HelperError> {
        let mut baseline = HelperTranscriptLog::new();
        let mut tampered = HelperTranscriptLog::new();
        for seq in 1u64..=3 {
            baseline.record_exchange(sample_entry(seq, 100, true))?;
            let mut entry = sample_entry(seq, 100, true);
            if seq == 2 {
                entry.response_blake3_hex = hex_digest(b"drifted-response");
            }
            tampered.record_exchange(entry)?;
        }

        assert_eq!(
            baseline.verify_replay_against(&tampered),
            TranscriptReplayVerdict {
                matched: false,
                checked_entries: 2,
                first_mismatch_seq: Some(2),
            }
        );

        let mut shorter = HelperTranscriptLog::new();
        shorter.record_exchange(sample_entry(1, 100, true))?;
        assert_eq!(
            baseline.verify_replay_against(&shorter),
            TranscriptReplayVerdict {
                matched: false,
                checked_entries: 1,
                first_mismatch_seq: Some(2),
            }
        );
        assert_eq!(
            shorter.verify_replay_against(&baseline),
            TranscriptReplayVerdict {
                matched: false,
                checked_entries: 1,
                first_mismatch_seq: Some(2),
            }
        );
        Ok(())
    }

    #[test]
    fn serializes_transcript_log_to_json() -> Result<(), HelperError> {
        let mut log = HelperTranscriptLog::new();
        let entry = sample_entry(7, 320, false);
        log.record_exchange(entry.clone())?;

        let json = log.to_json();
        assert_eq!(
            json.get("max_entries").and_then(JsonValue::as_i64),
            Some(MAX_TRANSCRIPT_ENTRIES as i64)
        );
        assert_eq!(json.get("entry_count").and_then(JsonValue::as_i64), Some(1));
        assert_eq!(
            json.get("p95_duration_us").and_then(JsonValue::as_i64),
            Some(320)
        );

        let items = json.get("entries").and_then(JsonValue::as_array);
        assert_eq!(items.map(<[JsonValue]>::len), Some(1));
        let first = items.and_then(|slice| slice.first());
        assert_eq!(
            first.and_then(|v| v.get("seq")).and_then(JsonValue::as_i64),
            Some(7)
        );
        assert_eq!(
            first
                .and_then(|v| v.get("kind"))
                .and_then(JsonValue::as_str),
            Some(entry.kind.as_str())
        );
        assert_eq!(
            first
                .and_then(|v| v.get("request_blake3_hex"))
                .and_then(JsonValue::as_str),
            Some(entry.request_blake3_hex.as_str())
        );
        assert_eq!(
            first
                .and_then(|v| v.get("response_blake3_hex"))
                .and_then(JsonValue::as_str),
            Some(entry.response_blake3_hex.as_str())
        );
        assert_eq!(
            first
                .and_then(|v| v.get("duration_us"))
                .and_then(JsonValue::as_i64),
            Some(320)
        );
        assert_eq!(
            first.and_then(|v| v.get("ok")).and_then(JsonValue::as_bool),
            Some(false)
        );
        Ok(())
    }
}
